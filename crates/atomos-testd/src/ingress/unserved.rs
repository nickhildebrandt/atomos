// SPDX-License-Identifier: Apache-2.0

//! `kea-serves-not <interface>` (docs/boot/testd.md): a network the
//! machine only joined is served by no Kea of the machine's. The kernel has
//! the interface, some network's Kea runs and holds a packet socket, and no
//! Kea holds one on the interface -- whatever its configuration says, and
//! however it says it. With no interface, or no Kea serving anywhere, no
//! socket on it is no evidence, and the claim fails saying which. Read from
//! the kernel's own account, `/proc/net/packet` and each Kea's descriptors,
//! not by a script through `ip`, `ss` and `awk`, which leave the image with
//! Debian (archreview-r26 R26-6).

use super::units::{Units, answered};
use crate::answer::Answer;

/// The kind it answers.
pub(crate) const KIND: &str = "kea-serves-not";

/// `kea-serves-not` asked with `fields`: none where they are not one
/// interface.
pub(crate) fn about(fields: &[&str], units: &mut dyn Units) -> Option<Answer> {
    match fields {
        [interface] => Some(answered(unserved(interface, units))),
        _ => None,
    }
}

/// No Kea serving `interface`, which is there, while one serves elsewhere.
fn unserved(interface: &str, units: &mut dyn Units) -> Result<String, String> {
    let Some(index) = units.index(interface) else {
        return Err(format!(
            "{interface} is not there: no Kea's socket is no evidence"
        ));
    };
    let keas = units.keas()?;
    if keas.values().all(|kea| kea.sockets.is_empty()) {
        return Err("Kea serves on no interface".to_owned());
    }
    let serving: Vec<&str> = keas
        .iter()
        .filter(|(_, kea)| kea.sockets.contains(&index))
        .map(|(network, _)| network.as_str())
        .collect();
    if serving.is_empty() {
        let elsewhere: Vec<&str> = keas
            .iter()
            .filter(|(_, kea)| !kea.sockets.is_empty())
            .map(|(network, _)| network.as_str())
            .collect();
        Ok(format!(
            "no Kea holds a packet socket on {interface} (index {index}); the Kea of {} serves",
            elsewhere.join(", ")
        ))
    } else {
        Err(format!(
            "the Kea of {} holds a packet socket on {interface} (index {index})",
            serving.join(", ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::about;
    use crate::answer::Answer;
    use crate::ingress::units::tests::stand::{Looks, Machine, kea, running};

    /// A machine whose `external` is index 5 where `there`, and whose LAN's
    /// Kea holds packet sockets on `sockets`.
    fn machine(there: bool, sockets: &[u32]) -> Machine {
        Machine {
            indices: BTreeMap::from([("external".to_owned(), Looks::of([there.then_some(5)]))]),
            keas: Looks::of([Ok(running(&[("lan", kea("a", 1, sockets))]))]),
            ..Machine::default()
        }
    }

    fn asked(machine: &mut Machine) -> String {
        match about(&["external"], machine) {
            Some(Answer::Ok(_)) => "held".to_owned(),
            Some(Answer::Failed(why)) => why,
            other => format!("{other:?}"),
        }
    }

    #[test]
    fn a_joined_network_is_served_by_no_kea_while_one_serves_elsewhere() {
        // Technique: equivalence partitioning -- the interface there or
        // not, Kea serving nowhere, elsewhere, or on it.
        assert_eq!(asked(&mut machine(true, &[3])), "held");
        assert_eq!(
            asked(&mut machine(true, &[3, 5])),
            "the Kea of lan holds a packet socket on external (index 5)"
        );
        assert_eq!(asked(&mut machine(true, &[])), "Kea serves on no interface");
        assert_eq!(
            asked(&mut machine(false, &[3])),
            "external is not there: no Kea's socket is no evidence"
        );
        let mut none = machine(true, &[3]);
        none.keas = Looks::of([Ok(BTreeMap::new())]);
        assert_eq!(asked(&mut none), "Kea serves on no interface");
        let mut unseen = machine(true, &[3]);
        unseen.keas = Looks::of([Err("systemctl: no bus".to_owned())]);
        assert_eq!(asked(&mut unseen), "systemctl: no bus");
    }

    #[test]
    fn a_claim_of_no_one_interface_is_not_this_kind_s() {
        assert!(about(&[], &mut machine(true, &[3])).is_none());
        assert!(about(&["a", "b"], &mut machine(true, &[3])).is_none());
    }

    #[test]
    fn where_it_holds_it_says_the_interface_and_who_serves() {
        assert_eq!(
            about(&["external"], &mut machine(true, &[3])),
            Some(Answer::Ok(crate::answer::value(
                "no Kea holds a packet socket on external (index 5); the Kea of lan serves"
            )))
        );
    }
}
