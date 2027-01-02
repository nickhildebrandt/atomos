// SPDX-License-Identifier: Apache-2.0

//! What the prober stands on, on a segment of the project's other machines
//! the image is not on: a neighbour's way out, as the world behind it --
//! beyond the provider the test stands in front of one it dials -- (Q-330);
//! and each network on it that the other end of a link of the image's runs,
//! as a client there, so that what the image claims crosses the link, and
//! what it claims does not, is asked from the other site's networks as from
//! its own (Q-274, realuse-r12-1).

use std::fmt::Write as _;
use std::path::Path;

use atomos_config::expectations::wire::{NETWORKS, Network};
use atomos_error::Error;

use super::neighbouring::world_beyond;
use super::{Neighbour, plan};

/// A network the prober stands on: the neighbour's line of it, as its
/// networks file has it, the network, and whether the segment carries it
/// tagged.
pub(super) type Stood = (String, String, bool);

/// What the prober stands on on `segment`, which the image is not on, of
/// `neighbours` -- `linked` the names of those at the other end of a link of
/// the image's: the first way out on it, untagged, and each network on it
/// that a linked neighbour runs. None where it stands on nothing there. With
/// the provider the test stands in front of a way out the neighbour dials
/// ([`world_beyond`]), its files under `at`, beyond which the prober stands.
///
/// # Errors
///
/// A neighbour's networks file with a line that is no network, said with
/// the neighbour's name; and a provider that cannot be stood in front of a
/// way out dialled, as [`world_beyond`] says.
pub(super) fn stood_on(
    neighbours: &[Neighbour],
    linked: &[String],
    segment: &plan::Segment,
    at: &Path,
) -> Result<(Vec<Stood>, Option<atomos_provider_simulator::Concentrator>), Error> {
    let (out, provider) = world_beyond(neighbours, segment, at)?;
    let mut stood: Vec<Stood> = out
        .into_iter()
        .map(|line| (line, segment.name.clone(), false))
        .collect();
    for (machine, _) in &segment.ports {
        let neighbour = &neighbours[machine - 1];
        if !linked.contains(&neighbour.name) {
            continue;
        }
        let said = |why: Error| Error::message(format!("{}: its networks, {why}", neighbour.name));
        for (network, tagged) in &segment.carries {
            if let Some(line) = served(&neighbour.carried.networks, network).map_err(said)? {
                stood.push((line, network.clone(), *tagged));
            }
        }
    }
    Ok((stood, provider))
}

/// What the prober is handed of what it `stood` on, its card `prober`
/// there: each network's line into the first of `handed`, the networks it
/// stands on, and its wire -- the network, the card, and whether it is
/// tagged there -- into the second, its wires (docs/boot/testd.md).
pub(super) fn handed(stood: &[Stood], prober: &str, handed: (&mut String, &mut String)) {
    let (networks, wires) = handed;
    for (line, network, tagged) in stood {
        let _ = writeln!(networks, "{line}");
        let tagged = if *tagged { "tagged" } else { "untagged" };
        let _ = writeln!(wires, "{network}\t{prober}\t{tagged}");
    }
}

/// A network a neighbour runs: its line in the networks its image carries,
/// where it provides `network`.
///
/// # Errors
///
/// A line of `networks` that is no network, or one its form cannot write
/// again.
fn served(networks: &str, network: &str) -> Result<Option<String>, Error> {
    let found = Network::all(networks)?
        .into_iter()
        .find(|it| it.name == network && it.role == "provider");
    Ok(found.map(|it| NETWORKS.write(it.columns())).transpose()?)
}

#[cfg(test)]
mod tests {
    /// Verifies: REQ-NET-852. Technique: partition over a segment the image
    /// is not on -- a neighbour's way out, the networks the other end of the
    /// image's link runs on a trunk, both on one segment, the same of a
    /// neighbour it has no link to, a wrong line. Oracle: specification
    /// (docs/boot/testd.md, `linked`: the prober stands as a client on each
    /// network the other end of a link runs).
    #[test]
    fn the_prober_stands_on_what_the_other_end_of_a_link_serves_and_nothing_of_another() {
        let directory = crate::testing::tests::a_project_s_directory(&["gw-hamburg"]);
        let at = directory.path();
        let mut neighbour = crate::testing::tests::a_machine_beside(
            &at.join("gw-hamburg"),
            &at.join("keys"),
            "gw-hamburg",
        );
        neighbour.carried.networks =
            "lan-ham\tprovider\t192.168.43.1/24\t43\t-\t-\t52:54:00:00:43:02\ttagged\t-\t-\n\
             mgmt-ham\tprovider\t192.168.44.1/28\t44\t-\t-\t52:54:00:00:43:02\ttagged\t-\t-\n\
             uplink\tconsumer\t198.51.100.20/24\t-\texposed\t-\t52:54:00:00:43:01\tuntagged\t-\t-\n"
                .to_owned();
        let lines: Vec<String> = neighbour
            .carried
            .networks
            .lines()
            .map(str::to_owned)
            .collect();
        let mut neighbours = [neighbour];
        let segment = |name: &str, carries: &[(&str, bool)]| super::plan::Segment {
            name: name.to_owned(),
            carries: carries
                .iter()
                .map(|(network, tagged)| ((*network).to_owned(), *tagged))
                .collect(),
            ports: vec![(1, 0)],
            prober: "52:54:00:00:43:99".to_owned(),
        };
        let linked = ["gw-hamburg".to_owned()];
        let stood =
            |neighbours: &[super::Neighbour], linked: &[String], on: super::plan::Segment| {
                super::stood_on(neighbours, linked, &on, at)
                    .expect("read")
                    .0
            };
        // Its way out: the world behind it, untagged.
        assert_eq!(
            stood(
                &neighbours,
                &linked,
                segment("uplink", &[("uplink", false)])
            ),
            [(lines[2].clone(), "uplink".to_owned(), false)]
        );
        // The networks it serves on a trunk: each, tagged as it is there;
        // and beside its way out on one segment, both.
        assert_eq!(
            stood(
                &neighbours,
                &linked,
                segment("lan-ham+mgmt-ham", &[("lan-ham", true), ("mgmt-ham", true)])
            ),
            [
                (lines[0].clone(), "lan-ham".to_owned(), true),
                (lines[1].clone(), "mgmt-ham".to_owned(), true)
            ]
        );
        assert_eq!(
            stood(
                &neighbours,
                &linked,
                segment("uplink", &[("uplink", false), ("lan-ham", true)])
            ),
            [
                (lines[2].clone(), "uplink".to_owned(), false),
                (lines[0].clone(), "lan-ham".to_owned(), true)
            ]
        );
        // Handed to the prober: each line, and each wire on its card there.
        let (mut networks, mut wires) = (String::new(), String::new());
        super::handed(
            &stood(
                &neighbours,
                &linked,
                segment("uplink", &[("uplink", false), ("lan-ham", true)]),
            ),
            "52:54:00:00:43:99",
            (&mut networks, &mut wires),
        );
        assert_eq!(networks, format!("{}\n{}\n", lines[2], lines[0]));
        assert_eq!(
            wires,
            "uplink\t52:54:00:00:43:99\tuntagged\nlan-ham\t52:54:00:00:43:99\ttagged\n"
        );
        // A neighbour the image has no link to: nothing of its own networks.
        assert_eq!(
            stood(&neighbours, &[], segment("lan-ham", &[("lan-ham", false)])),
            []
        );
        // A line of another form is said with the machine, never passed over.
        neighbours[0]
            .carried
            .networks
            .push_str("lte\tconsumer\tdhcp\n");
        let refused = super::stood_on(
            &neighbours,
            &linked,
            &segment("lan-ham", &[("lan-ham", false)]),
            at,
        )
        .map(|(stood, _)| stood)
        .expect_err("a wrong line");
        assert_eq!(
            refused.to_string(),
            "gw-hamburg: its networks, line 4 has no column `vlan`: write it, a tab before it"
        );
    }
}
