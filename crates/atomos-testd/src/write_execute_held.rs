// SPDX-License-Identifier: Apache-2.0

//! `write-xor-execute-held` (docs/boot/testd.md): every unit asked that
//! holds `MemoryDenyWriteExecute=yes` holds what holds the directive --
//! each closure of [`WRITE_XOR_EXECUTE`] as the system's manager shows it
//! -- and one of them at least holds the directive (roadmap M4.330,
//! archreview-r163 R163-3). A list of places (`NoExecPaths=`, `ExecPaths=`)
//! is shown with every place a unit says after the closure, so it holds
//! where it begins with the closure's places; a filter's refused calls are
//! shown as the allow list without them, so it holds where that list is
//! there and names none of them (measured on atomos-build18, 2026-12-31,
//! systemd 257.13).

use atomos_program_manifest::WRITE_XOR_EXECUTE;

use crate::answer::{Answer, value};
use crate::early::Systemctl;

/// The kind of the claim it answers.
pub(crate) const KIND: &str = "write-xor-execute-held";

/// The directive the closures hold.
const DIRECTIVE: &str = "MemoryDenyWriteExecute";

/// `write-xor-execute-held` asked of the units in `fields`: none where no
/// unit is named.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    (kind == KIND && !fields.is_empty()).then(|| held(fields))
}

/// Whether every unit of `units` that holds `MemoryDenyWriteExecute=yes`
/// holds `WRITE_XOR_EXECUTE` on this machine, one at least: the answer of
/// [`Check::WriteXorExecuteHeld`](atomos_test_world::claim::Check).
pub(crate) fn of_units(units: &[&str]) -> Answer {
    judged(units, &crate::early::on_the_machine)
}

/// Whether every unit of `units` that holds the directive holds each
/// closure, as `systemctl` shows them: failed at the first unit that does
/// not, naming it and the closure, or where none holds the directive.
fn judged(units: &[&str], systemctl: Systemctl<'_>) -> Answer {
    let mut holding = 0_usize;
    for unit in units {
        match held(unit, systemctl) {
            Held::Holding => holding += 1,
            Held::Without => {}
            Held::Not(why) => return Answer::Failed(why),
        }
    }
    if holding == 0 {
        return Answer::Failed(format!(
            "none of the {} units asked holds {DIRECTIVE}=yes",
            units.len()
        ));
    }
    Answer::Ok(value(format!(
        "{holding} of the {} units hold {DIRECTIVE}=yes and what holds it",
        units.len()
    )))
}

/// What a unit was found to hold.
enum Held {
    /// Not the directive: nothing asked of it.
    Without,
    /// The directive, and each closure.
    Holding,
    /// The directive without a closure, or the manager did not answer:
    /// which, and why.
    Not(String),
}

/// What `unit` holds, as `systemctl` shows it.
fn held(unit: &str, systemctl: Systemctl<'_>) -> Held {
    let shown = |property: &str| systemctl(&["show", "--value", "--property", property, unit]);
    match shown(DIRECTIVE) {
        Ok(directive) if directive.trim() == "yes" => {}
        Ok(_) => return Held::Without,
        Err(why) => return Held::Not(why),
    }
    for &(property, closure) in WRITE_XOR_EXECUTE {
        let value = match shown(property) {
            Ok(value) => value,
            Err(why) => return Held::Not(why),
        };
        if !closed(value.trim(), closure) {
            return Held::Not(format!(
                "{unit} holds {DIRECTIVE}=yes, and its {property} shown as {:?} does not hold \
                 {property}={closure}",
                value.trim()
            ));
        }
    }
    Held::Holding
}

/// Whether `value`, a property as the manager shows it, holds `closure`:
/// the calls a `~` refuses absent from an allow list that is there; else
/// the closure's words first.
fn closed(value: &str, closure: &str) -> bool {
    match closure.strip_prefix('~') {
        Some(calls) => {
            let refused: Vec<&str> = calls.split_whitespace().collect();
            !value.is_empty() && !value.split_whitespace().any(|call| refused.contains(&call))
        }
        None => format!("{value} ").starts_with(&format!("{closure} ")),
    }
}

#[cfg(test)]
mod tests {
    use super::{KIND, about, closed, judged};
    use crate::answer::{Answer, value};

    /// A manager that shows `units`, each with its properties, and fails an
    /// ask of another.
    fn manager(
        units: &'static [(&'static str, &'static [(&'static str, &'static str)])],
    ) -> impl Fn(&[&str]) -> Result<String, String> {
        move |arguments: &[&str]| match arguments {
            ["show", "--value", "--property", property, unit] => units
                .iter()
                .find(|(name, _)| name == unit)
                .map(|(_, shown)| {
                    shown
                        .iter()
                        .find(|(name, _)| name == property)
                        .map_or_else(String::new, |(_, value)| format!("{value}\n"))
                })
                .ok_or_else(|| format!("no unit {unit}")),
            _ => Err(format!("asked {arguments:?}")),
        }
    }

    /// A unit that holds the directive and every closure, with places and
    /// calls of its own after them.
    const HOLDING: &[(&str, &str)] = &[
        ("MemoryDenyWriteExecute", "yes"),
        ("SystemCallFilter", "accept access arch_prctl brk"),
        ("NoExecPaths", "/ /dev /tmp /var/tmp /var/lib/keeper"),
        ("ExecPaths", "/usr /usr/libexec/keeper"),
    ];

    /// Verifies: REQ-SEC-37, M4.330. Technique: partition. Oracle:
    /// specification: a unit without the directive is passed over, one
    /// with it holds every closure, and one holding it at least is needed.
    #[test]
    fn units_holding_the_directive_hold_each_closure_and_one_holds_it() {
        let shown = manager(&[
            ("keeper.service", HOLDING),
            ("loose.service", &[("MemoryDenyWriteExecute", "no")]),
        ]);
        assert_eq!(
            judged(&["keeper.service", "loose.service"], &shown),
            Answer::Ok(value(
                "1 of the 2 units hold MemoryDenyWriteExecute=yes and what holds it"
            ))
        );
        assert_eq!(
            judged(&["loose.service"], &shown),
            Answer::Failed("none of the 1 units asked holds MemoryDenyWriteExecute=yes".to_owned())
        );
    }

    /// Verifies: REQ-SEC-37, M4.330. Technique: partition. Oracle:
    /// specification: each closure missing fails, naming the unit and it.
    #[test]
    fn a_unit_without_a_closure_fails_naming_it() {
        let shown = manager(&[(
            "keeper.service",
            &[
                ("MemoryDenyWriteExecute", "yes"),
                ("SystemCallFilter", "accept shmat"),
                ("NoExecPaths", "/ /dev /tmp /var/tmp"),
                ("ExecPaths", "/usr"),
            ],
        )]);
        assert_eq!(
            judged(&["keeper.service"], &shown),
            Answer::Failed(
                "keeper.service holds MemoryDenyWriteExecute=yes, and its SystemCallFilter shown \
                 as \"accept shmat\" does not hold SystemCallFilter=~shmat shmget"
                    .to_owned()
            )
        );
        // And a manager that does not answer fails it by what it said.
        assert_eq!(
            judged(&["other.service"], &shown),
            Answer::Failed("no unit other.service".to_owned())
        );
    }

    /// Verifies: REQ-SEC-37, M4.330. Technique: boundary. Oracle:
    /// specification: places begin with the closure's, whole words; a
    /// filter is there and names no refused call.
    #[test]
    fn a_closure_is_held_by_its_words_first_or_its_calls_absent() {
        assert!(closed("/ /dev /tmp /var/tmp", "/ /dev /tmp /var/tmp"));
        assert!(closed("/usr /opt", "/usr"));
        assert!(!closed("/usrlocal", "/usr"));
        assert!(!closed("/opt /usr", "/usr"));
        assert!(!closed("", "/usr"));
        assert!(closed("accept brk", "~shmat shmget"));
        assert!(!closed("accept shmget", "~shmat shmget"));
        assert!(!closed("", "~shmat shmget"));
    }

    /// Verifies: M4.330. Technique: partition. Oracle: specification: the
    /// kind with a unit at least is this claim's; any other is not.
    #[test]
    fn the_claim_is_asked_with_a_unit_at_least() {
        assert_eq!(about(KIND, &[]), None);
        assert_eq!(about("profile-enforced", &["a"]), None);
    }
}
