// SPDX-License-Identifier: Apache-2.0

//! `bpf-unheld` (docs/boot/testd.md, decision 0086): once the machine has
//! settled, no process of the machine's own units of atomos's holds a right
//! to the `bpf` call -- `CAP_BPF`, or `CAP_SYS_ADMIN`, which permits it
//! too, and with it the loading of a program into the kernel; and the units
//! that load the ingress program and attach it have no process left, their
//! oneshots done. What they made stays pinned; nothing that reads what a
//! client sends holds the right to change it. The test's own units -- the
//! daemon, which loads the image's object to ask the kernel about it, among
//! them -- are no units of the machine's, and are passed over by where they
//! run ([`super::units::machine_s_unit`]), never by their names.

use atomos_ingress_definition::units::UNIT;

use super::units::{Units, answered};
use crate::answer::Answer;

/// The kind it answers.
pub(crate) const KIND: &str = "bpf-unheld";

/// What the names of the units that attach the program begin with: a
/// network's, and a bond's card's.
const ATTACHING: [&str; 2] = ["atomos-ingress@", "atomos-ingress-card@"];

/// `bpf-unheld` asked with `fields`: none where there are any.
pub(crate) fn about(fields: &[&str], units: &mut dyn Units) -> Option<Answer> {
    fields.is_empty().then(|| answered(unheld(units)))
}

/// No process of the machine's units of atomos's holding a right to the
/// `bpf` call, and none left of the units that load and attach the
/// program -- and, where it held, how many processes were looked at.
fn unheld(units: &mut dyn Units) -> Result<String, String> {
    let processes = units.processes()?;
    let named = |process: &&super::units::Process| format!("{} ({})", process.unit, process.pid);
    let holding: Vec<String> = processes
        .iter()
        .filter(|process| process.bpf)
        .map(|process| named(&process))
        .collect();
    if !holding.is_empty() {
        return Err(format!(
            "CAP_BPF or CAP_SYS_ADMIN is held by {}: a process of atomos's that may load a \
             program into the kernel, once the program is loaded and attached",
            holding.join(", ")
        ));
    }
    let left: Vec<String> = processes
        .iter()
        .filter(|process| {
            process.unit == UNIT
                || ATTACHING
                    .iter()
                    .any(|attaching| process.unit.starts_with(attaching))
        })
        .map(|process| named(&process))
        .collect();
    if left.is_empty() {
        Ok(format!(
            "{} of atomos's units, none holding CAP_BPF or CAP_SYS_ADMIN and none of a loading \
             unit",
            crate::answer::counted(processes.len(), "process", "processes")
        ))
    } else {
        Err(format!(
            "the units that load and attach the ingress program have processes left: {}",
            left.join(", ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::about;
    use crate::answer::Answer;
    use crate::ingress::units::Process;
    use crate::ingress::units::tests::stand::Machine;

    fn process(unit: &str, pid: u32, bpf: bool) -> Process {
        Process {
            unit: unit.to_owned(),
            pid,
            bpf,
        }
    }

    fn asked(processes: Result<Vec<Process>, String>) -> Option<Answer> {
        about(
            &[],
            &mut Machine {
                processes: Some(processes),
                ..Machine::default()
            },
        )
    }

    #[test]
    fn none_holding_the_right_and_no_loader_left_holds() {
        assert_eq!(
            asked(Ok(vec![
                process("atomos-ingress-clients.service", 41, false),
                process("atomos-lease-names.service", 42, false),
            ])),
            Some(Answer::Ok(crate::answer::value(
                "2 processes of atomos's units, none holding CAP_BPF or CAP_SYS_ADMIN and none of \
                 a loading unit"
            )))
        );
    }

    #[test]
    fn a_process_holding_the_right_or_a_loader_left_fails_naming_it() {
        assert_eq!(
            asked(Ok(vec![
                process("atomos-ingress-clients.service", 41, true),
                process("atomos-held-bpf.service", 43, true),
            ])),
            Some(Answer::Failed(
                "CAP_BPF or CAP_SYS_ADMIN is held by atomos-ingress-clients.service (41), atomos-held-bpf.service \
                 (43): a process of atomos's that may load a program into the kernel, once the \
                 program is loaded and attached"
                    .to_owned()
            ))
        );
        assert_eq!(
            asked(Ok(vec![
                process("atomos-ingress.service", 7, false),
                process("atomos-ingress@lan.service", 8, false),
                process("atomos-ingress-card@52:54:00:00:01:02.service", 9, false),
            ])),
            Some(Answer::Failed(
                "the units that load and attach the ingress program have processes left: \
                 atomos-ingress.service (7), atomos-ingress@lan.service (8), \
                 atomos-ingress-card@52:54:00:00:01:02.service (9)"
                    .to_owned()
            ))
        );
        assert_eq!(
            asked(Err("no /proc".to_owned())),
            Some(Answer::Failed("no /proc".to_owned()))
        );
    }

    #[test]
    fn asked_with_fields_it_is_no_claim_of_this_kind() {
        assert_eq!(about(&["lan"], &mut Machine::default()), None);
    }
}
