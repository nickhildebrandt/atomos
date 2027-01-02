// SPDX-License-Identifier: Apache-2.0

//! The baseline every service unit carries (§12), and how a unit of a named
//! exception departs from it, as systemd shows them: one table each,
//! [`BASELINE`] and [`A_BROWSER`](atomos_program_manifest::A_BROWSER), which the unit writer writes every unit
//! from (`atomos_program_manifest`) and the claims read back from
//! `systemctl show` -- the claims' own copy, once held equal to the unit
//! writer's by a test, is gone (archreview-r5 R5-6).

use atomos_program_manifest::{BASELINE, Departure, WRITE_XOR_EXECUTE};

use super::quoted;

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

/// How `systemctl show` reports a closure of [`WRITE_XOR_EXECUTE`], what
/// holds the baseline's `MemoryDenyWriteExecute=yes` (archreview-r163
/// R163-3): never as written, as each is a list systemd merges with what a
/// unit says after it (measured on atomos-build18, 2026-12-31, systemd
/// 257.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClosureShown {
    /// A list of paths that holds the closure's, each a whole word, in
    /// any place and number: `NoExecPaths=` and `ExecPaths=`, which systemd
    /// adds up from every line of a unit that says them, its specifiers
    /// resolved -- a project service's walls say `NoExecPaths=/` before the
    /// closure, so `/` stands twice -- and in whose order systemd reads
    /// nothing.
    Holds {
        /// The property.
        property: &'static str,
        /// The closure's words.
        words: &'static str,
    },
    /// The allow list systemd shows of a filter, without the calls the
    /// closure refuses after it.
    Without {
        /// The property.
        property: &'static str,
        /// The calls refused, as written.
        calls: &'static str,
    },
}

/// Every closure of [`WRITE_XOR_EXECUTE`], as `systemctl show` reports it
/// ([`ClosureShown`]).
pub(crate) fn write_xor_execute_as_systemd_shows() -> impl Iterator<Item = ClosureShown> {
    WRITE_XOR_EXECUTE
        .iter()
        .map(|&(property, value)| match value.strip_prefix('~') {
            Some(calls) => ClosureShown::Without { property, calls },
            None => ClosureShown::Holds {
                property,
                words: value,
            },
        })
}

/// A test for `sh` that `unit`, of the system's manager, holds every
/// closure of [`WRITE_XOR_EXECUTE`] as `systemctl show` reports it: each
/// list holding every word of the closure's, and the allow list of its
/// filter without a call the closure refuses -- and a filter there.
#[must_use]
pub(crate) fn write_xor_execute_shown_by(unit: &str) -> String {
    let unit = quoted(unit);
    write_xor_execute_as_systemd_shows()
        .map(|shown| closure_shown_by(shown, &unit))
        .collect::<Vec<_>>()
        .join(" && ")
}

/// A test for `sh` that `unit`, of the system's manager, holds the path
/// lists of [`WRITE_XOR_EXECUTE`] as `systemctl show` reports them, each
/// holding every word of the closure's, as [`write_xor_execute_shown_by`]
/// asks them: that it runs no code from `/` but from the image's trees.
/// A place a unit lets run code beside them is not asked.
#[must_use]
pub(crate) fn execute_paths_shown_by(unit: &str) -> String {
    let unit = quoted(unit);
    write_xor_execute_as_systemd_shows()
        .filter(|shown| matches!(shown, ClosureShown::Holds { .. }))
        .map(|shown| closure_shown_by(shown, &unit))
        .collect::<Vec<_>>()
        .join(" && ")
}

/// The test for `sh` that the unit `unit`, quoted, holds the closure
/// `shown` as `systemctl show` reports it: for a path list, every word of
/// the closure's a whole word of the list, the words missing said and
/// failing it.
fn closure_shown_by(shown: ClosureShown, unit: &str) -> String {
    match shown {
        ClosureShown::Holds { property, words } => format!(
            "f=$(systemctl show -P {property} {unit}) && ! for w in {}; do printf '%s\\n' $f \
             | grep -qxF -- \"$w\" || echo \"{property} lacks $w\"; done | grep .",
            words.split(' ').map(quoted).collect::<Vec<_>>().join(" ")
        ),
        ClosureShown::Without { property, calls } => format!(
            "f=$(systemctl show -P {property} {unit}) && [ -n \"$f\" ] && ! printf '%s\\n' $f \
             | grep -qxE {}",
            quoted(&calls.replace(' ', "|"))
        ),
    }
}

#[cfg(test)]
mod tests {
    use atomos_program_manifest::{A_BROWSER, BASELINE};

    use super::{
        ClosureShown, baseline_as_systemd_shows, execute_paths_shown_by,
        write_xor_execute_as_systemd_shows, write_xor_execute_shown_by,
    };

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

    /// Verifies: REQ-SEC-37. Technique: exhaustive. Oracle: `systemctl
    /// show` of a unit file of the closures and its places, measured on
    /// atomos-build18, 2026-12-31 (systemd 257.13): `ExecPaths=/usr`,
    /// `NoExecPaths=/ /dev /tmp /var/tmp` then each place resolved, the
    /// filter's allow list without `shmat` and `shmget`.
    #[test]
    fn systemd_shows_each_closure_of_write_xor_execute_as_a_list_of_its_own() {
        assert_eq!(
            write_xor_execute_as_systemd_shows().collect::<Vec<_>>(),
            [
                ClosureShown::Without {
                    property: "SystemCallFilter",
                    calls: "shmat shmget"
                },
                ClosureShown::Holds {
                    property: "NoExecPaths",
                    words: "/ /dev /tmp /var/tmp"
                },
                ClosureShown::Holds {
                    property: "ExecPaths",
                    words: "/usr"
                },
            ]
        );
        let noexec = "f=$(systemctl show -P NoExecPaths 'a.service') && ! for w in '/' '/dev' \
                      '/tmp' '/var/tmp'; do printf '%s\\n' $f | grep -qxF -- \"$w\" || echo \
                      \"NoExecPaths lacks $w\"; done | grep .";
        let exec = "f=$(systemctl show -P ExecPaths 'a.service') && ! for w in '/usr'; do \
                    printf '%s\\n' $f | grep -qxF -- \"$w\" || echo \"ExecPaths lacks $w\"; \
                    done | grep .";
        assert_eq!(
            write_xor_execute_shown_by("a.service"),
            format!(
                "f=$(systemctl show -P SystemCallFilter 'a.service') && [ -n \"$f\" ] && ! \
                 printf '%s\\n' $f | grep -qxE 'shmat|shmget' && {noexec} && {exec}"
            )
        );
        assert_eq!(
            execute_paths_shown_by("a.service"),
            format!("{noexec} && {exec}")
        );
    }
}
