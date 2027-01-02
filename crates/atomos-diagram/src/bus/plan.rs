// SPDX-License-Identifier: Apache-2.0

//! The plan a network figure is drawn from: its sites, its networks and its
//! machines, each named as its caller's model names it, held together when
//! it is made ([`Plan::new`]) -- and the boxes the layout draws its machines
//! in, one machine a box or, aggregated, the machines alike in one.

use std::collections::{BTreeMap, BTreeSet};

use atomos_ip_address::Prefix;

use crate::drawing::{ElementId, Link, Meaning};

/// The longest name a site, a network or a machine may have: 48
/// characters, so that every id a figure makes of a name stays within an
/// element's id ([`crate::drawing::LONGEST_ID`], 64): `machine-<name>` and
/// `network-<name>` at 56 the longest, `rise-<name>` shorter, and
/// `stub-<name>-<n>` and `wrap-<name>-<n>` with up to ten digits of their
/// number.
pub const LONGEST_NAME: usize = 48;

/// A site: a place the project's machines stand in, drawn as a cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// Its name, `berlin`.
    pub name: String,
    /// What its cluster's heading says: `Berlin (head office)`.
    pub heading: String,
    /// What the house style colours it by.
    pub meanings: BTreeSet<Meaning>,
    /// Where its cluster leads.
    pub link: Option<Link>,
}

/// Where a network is, which says how it is drawn.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reach {
    /// A network of the site named: a bus in its cluster.
    Site(String),
    /// A provider's line at the site named: a bus in its cluster, at its
    /// top, with a line up to the Internet.
    Provider(String),
    /// A network between sites -- a site link, carried over their provider
    /// lines: a dashed bus between the sites' clusters, which their routers
    /// join.
    Between,
}

/// A network: a bus its machines stand on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// Its name, `staff`.
    pub name: String,
    /// Where it is.
    pub reach: Reach,
    /// Its VLAN, if it is tagged.
    pub vlan: Option<u16>,
    /// Its prefixes, IPv4's and IPv6's.
    pub prefixes: Vec<Prefix>,
    /// What it is, in prose: `Fibre line (PPPoE)`.
    pub title: Option<String>,
    /// What else its label says: `provider line 1, 1000/500 Mbit/s`.
    pub detail: Option<String>,
    /// What the house style colours it by.
    pub meanings: BTreeSet<Meaning>,
    /// Where its bus leads.
    pub link: Option<Link>,
}

/// A machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// Its name, `gw01`.
    pub name: String,
    /// The name of the site it stands in.
    pub site: String,
    /// What it is, in prose -- `Workstation`, `Router (active)` -- which
    /// its box says below its name, and which machines are aggregated by.
    pub role: String,
    /// Whether it routes between its networks: a site's two routers that
    /// join the most of its networks are drawn as bars its buses end on.
    pub router: bool,
    /// The names of the networks it is on, in its caller's order.
    pub networks: Vec<String>,
    /// What the house style colours it by.
    pub meanings: BTreeSet<Meaning>,
    /// Where its box leads.
    pub link: Option<Link>,
}

atomos_error::error! {
    /// What a plan is refused for: a name that is no name, given twice, or
    /// naming what the plan does not have, or a machine that cannot stand
    /// where it says.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Inconsistent {
        /// A name a figure cannot make an element's id of.
        #[error(
            "{name:?} cannot name a site, a network or a machine of a figure: lower-case letters, \
             digits and single hyphens, beginning with a letter and ending with a letter or a digit, \
             at most 48 characters"
        )]
        Unnamable {
            /// The name refused.
            name: String,
        },
        /// Two sites, two networks or two machines of one name.
        #[error("the plan names two {kind}s {name:?}: each has a name of its own")]
        Twice {
            /// What is named twice: `site`, `network` or `machine`.
            kind: &'static str,
            /// The name.
            name: String,
        },
        /// A network or a machine at a site the plan does not have.
        #[error("{name:?} is at the site {site:?}, which the plan does not have")]
        NoSite {
            /// The network or the machine.
            name: String,
            /// The site it names.
            site: String,
        },
        /// A machine on a network the plan does not have.
        #[error("the machine {machine:?} is on the network {network:?}, which the plan does not have")]
        NoNetwork {
            /// The machine.
            machine: String,
            /// The network it names.
            network: String,
        },
        /// A machine on another site's network.
        #[error(
            "the machine {machine:?} is on the network {network:?} of another site: a machine is on \
             its own site's networks and on networks between sites"
        )]
        Foreign {
            /// The machine.
            machine: String,
            /// The network.
            network: String,
        },
        /// A machine that names one network twice.
        #[error("the machine {machine:?} names the network {network:?} twice")]
        Repeated {
            /// The machine.
            machine: String,
            /// The network.
            network: String,
        },
        /// A machine on no network, which no line joins to the plan.
        #[error("the machine {machine:?} is on no network")]
        Unattached {
            /// The machine.
            machine: String,
        },
    }
}

/// A plan that holds together: every name an element's id, each once of its
/// kind, every site and network a name refers to the plan's, every machine
/// on networks of its own site or between sites, each once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    sites: Vec<Site>,
    networks: Vec<Network>,
    machines: Vec<Machine>,
    /// Each machine's networks by their indices, in its caller's order:
    /// its names resolved once, when the plan is made.
    joined: Vec<Vec<usize>>,
}

impl Plan {
    /// The plan of `sites`, `networks` and `machines`, in their caller's
    /// orders, which the figure keeps where nothing else orders them.
    ///
    /// # Errors
    ///
    /// [`Inconsistent`] naming the first thing that does not hold together.
    pub fn new(
        sites: Vec<Site>,
        networks: Vec<Network>,
        machines: Vec<Machine>,
    ) -> Result<Self, Inconsistent> {
        let site_names = named("site", sites.iter().map(|site| &site.name))?;
        named("network", networks.iter().map(|network| &network.name))?;
        named("machine", machines.iter().map(|machine| &machine.name))?;
        let index: BTreeMap<&str, usize> = networks
            .iter()
            .enumerate()
            .map(|(at, network)| (network.name.as_str(), at))
            .collect();
        for network in &networks {
            if let Reach::Site(site) | Reach::Provider(site) = &network.reach
                && !site_names.contains(site)
            {
                return Err(Inconsistent::NoSite {
                    name: network.name.clone(),
                    site: site.clone(),
                });
            }
        }
        let mut joined = Vec::with_capacity(machines.len());
        for machine in &machines {
            if !site_names.contains(&machine.site) {
                return Err(Inconsistent::NoSite {
                    name: machine.name.clone(),
                    site: machine.site.clone(),
                });
            }
            if machine.networks.is_empty() {
                return Err(Inconsistent::Unattached {
                    machine: machine.name.clone(),
                });
            }
            let mut seen = BTreeSet::new();
            let mut on = Vec::with_capacity(machine.networks.len());
            for network in &machine.networks {
                let (name, named) = (machine.name.clone(), network.clone());
                let Some(at) = index.get(network.as_str()).copied() else {
                    return Err(Inconsistent::NoNetwork {
                        machine: name,
                        network: named,
                    });
                };
                if let Reach::Site(site) | Reach::Provider(site) = &networks[at].reach
                    && *site != machine.site
                {
                    return Err(Inconsistent::Foreign {
                        machine: name,
                        network: named,
                    });
                }
                if !seen.insert(at) {
                    return Err(Inconsistent::Repeated {
                        machine: name,
                        network: named,
                    });
                }
                on.push(at);
            }
            joined.push(on);
        }
        Ok(Self {
            sites,
            networks,
            machines,
            joined,
        })
    }

    /// Its sites, in their caller's order.
    #[must_use]
    pub fn sites(&self) -> &[Site] {
        &self.sites
    }

    /// Its networks, in their caller's order.
    #[must_use]
    pub fn networks(&self) -> &[Network] {
        &self.networks
    }

    /// Its machines, in their caller's order.
    #[must_use]
    pub fn machines(&self) -> &[Machine] {
        &self.machines
    }

    /// The networks of the machine of `index`, by their indices, in its
    /// caller's order.
    #[must_use]
    pub fn joined(&self, index: usize) -> &[usize] {
        &self.joined[index]
    }
}

/// The names of `all`, each an element's id within [`LONGEST_NAME`] and
/// none given twice.
fn named<'a>(
    kind: &'static str,
    all: impl Iterator<Item = &'a String>,
) -> Result<BTreeSet<&'a String>, Inconsistent> {
    let mut seen = BTreeSet::new();
    for name in all {
        if name.len() > LONGEST_NAME || ElementId::new(name).is_err() {
            return Err(Inconsistent::Unnamable { name: name.clone() });
        }
        if !seen.insert(name) {
            return Err(Inconsistent::Twice {
                kind,
                name: name.clone(),
            });
        }
    }
    Ok(seen)
}

/// A box of machines the layout places: one machine, or the machines of a
/// site alike in their networks, role and meanings, aggregated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Item {
    /// The machines it draws, by their indices in the plan, in name order.
    pub members: Vec<usize>,
    /// What its box's title says: the machine's name, or the members'
    /// names as runs and their count.
    pub title: String,
}

/// What machines aggregated as one box share: their networks by index,
/// sorted, their role and their meanings -- and, for a machine never
/// aggregated, its name.
type Alike<'p> = (Vec<usize>, &'p str, &'p BTreeSet<Meaning>, Option<&'p str>);

/// The boxes of `site`'s machines that are not among `bars`, in the order of
/// their first members' names: one box a machine, or -- `aggregate` -- one
/// box for the machines alike in their networks, their role and their
/// meanings, routers never aggregated.
pub(super) fn items(plan: &Plan, site: &str, bars: &[usize], aggregate: bool) -> Vec<Item> {
    let mut groups: BTreeMap<Alike<'_>, Vec<usize>> = BTreeMap::new();
    for (index, machine) in plan.machines.iter().enumerate() {
        if machine.site != site || bars.contains(&index) {
            continue;
        }
        let mut networks: Vec<usize> = plan.joined(index).to_vec();
        networks.sort_unstable();
        // A router, or a machine when nothing is aggregated, is a key of
        // its own.
        let alone = (machine.router || !aggregate).then_some(machine.name.as_str());
        groups
            .entry((networks, &machine.role, &machine.meanings, alone))
            .or_default()
            .push(index);
    }
    let mut items: Vec<Item> = groups
        .into_values()
        .map(|mut members| {
            members.sort_by(|one, two| plan.machines[*one].name.cmp(&plan.machines[*two].name));
            let names: Vec<&str> = members
                .iter()
                .map(|member| plan.machines[*member].name.as_str())
                .collect();
            let title = if let [name] = names.as_slice() {
                (*name).to_owned()
            } else {
                format!("{} ({})", runs(&names), names.len())
            };
            Item { members, title }
        })
        .collect();
    items.sort_by(|one, two| {
        plan.machines[one.members[0]]
            .name
            .cmp(&plan.machines[two.members[0]].name)
    });
    items
}

/// A name split for runs: its stem, the width of its closing number and
/// that number, if it is one.
type Numbered = (String, usize, Option<u64>);

/// How many runs a group's title names before it leaves the middle out.
const RUNS_SAID: usize = 3;

/// `names`, sorted, as runs: names of one stem whose numbers of one width
/// follow one another as the first and the last of them joined by an en
/// dash -- `ws01\u{2013}ws12` -- each run joined to the next by a comma;
/// of more than three runs, the first two and the last with an ellipsis
/// between.
pub(super) fn runs(names: &[&str]) -> String {
    let split = |name: &str| {
        let stem = name.trim_end_matches(|character: char| character.is_ascii_digit());
        let digits = &name[stem.len()..];
        (stem.to_owned(), digits.len(), digits.parse::<u64>().ok())
    };
    let mut runs: Vec<(String, String, Numbered)> = Vec::new();
    for name in names {
        let key = split(name);
        if let Some(last) = runs.last_mut()
            && let ((stem, width, Some(number)), (next_stem, next_width, Some(next))) =
                (&last.2, &key)
            && stem == next_stem
            && width == next_width
            && number.checked_add(1) == Some(*next)
        {
            (*name).clone_into(&mut last.1);
            last.2 = key;
            continue;
        }
        runs.push(((*name).to_owned(), (*name).to_owned(), key));
    }
    let said: Vec<String> = runs
        .iter()
        .map(|(first, last, _)| {
            if first == last {
                first.clone()
            } else {
                format!("{first}\u{2013}{last}")
            }
        })
        .collect();
    if said.len() > RUNS_SAID {
        format!(
            "{}, {}, \u{2026}, {}",
            said[0],
            said[1],
            said[said.len() - 1]
        )
    } else {
        said.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::runs;

    /// Verifies: REQ-DIAGRAM-38. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn names_that_follow_one_another_are_said_as_a_run() {
        assert_eq!(runs(&["ws01"]), "ws01");
        assert_eq!(runs(&["ws01", "ws02", "ws03"]), "ws01\u{2013}ws03");
        // One width: ws9 and ws10 are no run; nor are names of two stems.
        assert_eq!(runs(&["ws10", "ws9"]), "ws10, ws9");
        assert_eq!(runs(&["a1", "b2"]), "a1, b2");
        // A name without a number begins a run of its own.
        assert_eq!(runs(&["hub", "hub01"]), "hub, hub01");
        assert_eq!(
            runs(&["hub01", "plane01", "plane02", "plane03"]),
            "hub01, plane01\u{2013}plane03"
        );
        // More than three runs: the first two, an ellipsis and the last.
        assert_eq!(
            runs(&["a1", "a3", "a5", "a7", "a8"]),
            "a1, a3, \u{2026}, a7\u{2013}a8"
        );
        // A number past u64 is no number.
        let huge = "a99999999999999999999";
        assert_eq!(runs(&[huge, huge]), format!("{huge}, {huge}"));
    }
}
