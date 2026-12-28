// SPDX-License-Identifier: Apache-2.0

//! `xdp-served <interface>` (docs/boot/testd.md, decision 0086): the
//! network's own Kea serves it as the ingress program protects it. Where the
//! kernel has the interface, the Kea of the network holds a packet socket on
//! it and the network's statement names the port the program judges it on
//! -- the interface's own index, or the one its VLAN is on. Where the kernel
//! has it not, the network's Kea does not run -- bound to the network's
//! unit, bound to the interface -- and the boot's assessment said the
//! interface missing, critically: a fault of the hardware, which never fails
//! a boot (the owner's decision of 2026-12-16).

use super::units::{Units, kea_of};
use crate::answer::{Answer, Failing, Outcome, Said, content, value};

/// The kind it answers.
pub(crate) const KIND: &str = "xdp-served";

/// `xdp-served` asked with `fields`: none where they are not one
/// interface.
pub(crate) fn about(fields: &[&str], units: &mut dyn Units) -> Option<Answer> {
    match fields {
        [interface] => Some(match served(interface, units) {
            Ok(observed) => Answer::Ok(observed),
            Err(why) => why.into(),
        }),
        _ => None,
    }
}

/// The Kea of `interface` serving it as the program protects it -- and,
/// where it held, what was observed: the socket and the port stated, or the
/// assessment's line that said the interface missing, by its digest, as a
/// line of the journal is content; a stopped unit where the interface is
/// there and its Kea does not run.
fn served(interface: &str, units: &mut dyn Units) -> Result<Said, Failing> {
    let kea = kea_of(units, interface)?;
    let Some(index) = units.index(interface) else {
        if kea.is_some() {
            return Err(Failing::new(
                Outcome::Otherwise,
                format!("{interface} is not there, and its Kea runs: bound to nothing that is"),
            ));
        }
        // Found by the message's name and the interface the entry begins
        // with, never by its prose (decision 0256).
        let missing = atomos_ingress::assessment::missing(interface);
        return units
            .said()?
            .into_iter()
            .find(|said| said.starts_with(&missing))
            .map(content)
            .ok_or_else(|| {
                Failing::new(
                    Outcome::Otherwise,
                    format!(
                        "{interface} is not there, and the boot's assessment did not say so as \
                         a fault of the hardware"
                    ),
                )
            });
    };
    let Some(kea) = kea else {
        return Err(Failing::new(
            Outcome::Stopped,
            format!("no Kea runs for {interface}, which is there"),
        ));
    };
    let port = units.port(interface).unwrap_or(index);
    let stated = match units.statement(interface)? {
        None => {
            return Err(Failing::new(
                Outcome::Otherwise,
                format!("nothing states that the program protects {interface}"),
            ));
        }
        Some(text) => atomos_ingress_definition::protected::read(&text)
            .map_err(|error| format!("{interface}'s statement: {}", atomos_error::said(&error)))?,
    };
    if stated != port {
        return Err(Failing::new(
            Outcome::Otherwise,
            format!(
                "{interface}'s statement names the port {stated}, where its port is {port} now"
            ),
        ));
    }
    if !kea.sockets.contains(&index) {
        return Err(Failing::new(
            Outcome::Otherwise,
            format!(
                "the Kea of {interface} holds no packet socket on it (index {index}), which the \
             program protects on the port {port}"
            ),
        ));
    }
    Ok(value(format!(
        "the Kea of {interface} holds a packet socket on index {index}, and its statement \
         names the port {port}"
    )))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::about;
    use crate::answer::Answer;
    use crate::ingress::units::tests::stand::{Looks, Machine, kea, running};

    fn machine(lan: Option<u32>) -> Machine {
        Machine {
            indices: BTreeMap::from([("lan".to_owned(), Looks::of([lan]))]),
            ports: lan
                .map(|index| ("lan".to_owned(), index))
                .into_iter()
                .collect(),
            keas: Looks::of([Ok(running(&[("lan", kea("a", 1, &[3]))]))]),
            statements: BTreeMap::from([("lan".to_owned(), Ok(Some("3\n".to_owned())))]),
            ..Machine::default()
        }
    }

    fn asked(machine: &mut Machine) -> String {
        match about(&["lan"], machine) {
            Some(Answer::Ok(raw)) => raw.written(),
            Some(Answer::Failed(why)) => why,
            other => format!("{other:?}"),
        }
    }

    /// Requirement: M3.226 -- the claim's own read of the network's
    /// Kea finding it not running, where the interface is there, is a
    /// stopped unit. Technique: equivalence partitioning (another
    /// network's Kea alone runs). Oracle: the outcome the answer names.
    #[test]
    fn a_network_there_whose_kea_does_not_run_meets_a_stopped_unit() {
        let mut stopped = machine(Some(3));
        stopped.keas = Looks::of([Ok(running(&[("guests", kea("b", 1, &[3]))]))]);
        assert_eq!(
            about(&["lan"], &mut stopped),
            Some(Answer::Stopped(
                "no Kea runs for lan, which is there".to_owned()
            ))
        );
    }

    #[test]
    fn a_network_there_is_served_on_the_port_it_is_protected_on() {
        assert_eq!(
            asked(&mut machine(Some(3))),
            "the Kea of lan holds a packet socket on index 3, and its statement names the port 3"
        );
        // A VLAN's interface, protected on its port.
        let mut vlan = machine(Some(7));
        vlan.ports.insert("lan".to_owned(), 3);
        vlan.keas = Looks::of([Ok(running(&[("lan", kea("a", 1, &[7]))]))]);
        assert_eq!(
            asked(&mut vlan),
            "the Kea of lan holds a packet socket on index 7, and its statement names the port 3"
        );
    }

    #[test]
    fn a_network_there_unprotected_or_unserved_fails_saying_which() {
        let mut unserved = machine(Some(3));
        unserved.keas = Looks::of([Ok(running(&[("lan", kea("a", 1, &[]))]))]);
        assert_eq!(
            asked(&mut unserved),
            "the Kea of lan holds no packet socket on it (index 3), which the program protects \
             on the port 3"
        );
        let mut moved = machine(Some(3));
        moved
            .statements
            .insert("lan".to_owned(), Ok(Some("9\n".to_owned())));
        assert_eq!(
            asked(&mut moved),
            "lan's statement names the port 9, where its port is 3 now"
        );
        let mut none = machine(Some(3));
        none.statements.clear();
        assert_eq!(
            asked(&mut none),
            "nothing states that the program protects lan"
        );
        let mut garbled = machine(Some(3));
        garbled
            .statements
            .insert("lan".to_owned(), Ok(Some("three".to_owned())));
        assert!(asked(&mut garbled).starts_with("lan's statement: "));
        let mut unread = machine(Some(3));
        unread
            .statements
            .insert("lan".to_owned(), Err("refused".to_owned()));
        assert_eq!(asked(&mut unread), "refused");
        let mut unseen = machine(Some(3));
        unseen.keas = Looks::of([Err("no manager".to_owned())]);
        assert_eq!(asked(&mut unseen), "no manager");
    }

    #[test]
    fn a_network_not_there_is_a_fault_the_assessment_said_and_its_kea_does_not_run() {
        let mut missing = machine(None);
        missing.keas = Looks::of([Ok(running(&[("guests", kea("b", 1, &[5]))]))]);
        let line = format!(
            "{}no interface here, and none of its sockets is (52:54:00:00:00:03)",
            atomos_ingress::assessment::missing("lan")
        );
        missing.said = Some(Ok(vec!["something else".to_owned(), line.clone()]));
        // The line itself, as the journal holds it, is the evidence.
        assert_eq!(asked(&mut missing), crate::answer::content(line).written());
        // Another network said missing, or lan named past the entry's start:
        // not lan's.
        let mut other = machine(None);
        other.keas = Looks::of([Ok(BTreeMap::new())]);
        other.said = Some(Ok(vec![
            format!(
                "{}no interface here",
                atomos_ingress::assessment::missing("lanes")
            ),
            format!(
                "[network-unmade] {}",
                atomos_ingress::assessment::missing("lan")
            ),
        ]));
        assert_ne!(asked(&mut other), "held");
        let mut unsaid = machine(None);
        unsaid.keas = Looks::of([Ok(BTreeMap::new())]);
        assert_eq!(
            asked(&mut unsaid),
            "lan is not there, and the boot's assessment did not say so as a fault of the \
             hardware"
        );
        unsaid.said = Some(Err("no journal".to_owned()));
        assert_eq!(asked(&mut unsaid), "no journal");
        let mut unbound = machine(None);
        assert_eq!(
            asked(&mut unbound),
            "lan is not there, and its Kea runs: bound to nothing that is"
        );
    }

    #[test]
    fn asked_of_no_interface_or_of_two_it_is_no_claim_of_this_kind() {
        assert_eq!(about(&[], &mut Machine::default()), None);
        assert_eq!(about(&["lan", "voice"], &mut Machine::default()), None);
    }
}
