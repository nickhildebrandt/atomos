// SPDX-License-Identifier: Apache-2.0

//! A bridge's ports as the plan has them (research atomos-network-manager,
//! section 4.5; decision 0085): each port's VLANs and flags, and the
//! bridge's own VLANs, which the reconciler writes before the port is up
//! and alone writes (roadmap M5.42, re-estimated 2026-12-20). What a port
//! is set as comes from the derivations that know why -- the VLANs from
//! the networks (M5.42), isolation (M5.71), the port's role (M5.72), fast
//! leave from the census (M5.44) --; the plan says only what is to be.
//!
//! A port's spanning-tree state is mstpd's alone (decision 0085, M5.43):
//! no type here can say one, so the reconciler has none to write.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::names::{InterfaceName, VlanId};

/// The VLANs of a bridge's port, or of the bridge itself as the machine's
/// own port onto it (IEEE 802.1Q): the one VLAN untagged frames are of --
/// the port's VLAN id, whose frames leave it untagged as well -- and the
/// VLANs whose frames it carries tagged. A port of a bridge that filters by
/// VLAN carries nothing else: one with no VLAN carries nothing at all.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vlans {
    /// The VLAN its untagged frames are of, and whose frames leave it
    /// untagged: its port VLAN id.
    pub untagged: Option<VlanId>,
    /// The VLANs it carries tagged, each once and none of them the one
    /// untagged.
    pub tagged: Vec<VlanId>,
}

impl Vlans {
    /// Whether it carries no VLAN.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.untagged.is_none() && self.tagged.is_empty()
    }
}

impl fmt::Display for Vlans {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return formatter.write_str("no VLAN");
        }
        if let Some(untagged) = self.untagged {
            write!(formatter, "{} untagged", untagged.number())?;
        }
        if !self.tagged.is_empty() {
            let tagged: Vec<String> = self
                .tagged
                .iter()
                .map(|id| id.number().to_string())
                .collect();
            let and = if self.untagged.is_some() { " and " } else { "" };
            write!(formatter, "{and}{} tagged", tagged.join(", "))?;
        }
        Ok(())
    }
}

/// A flag of a bridge's port that the reconciler writes (`IFLA_BRPORT_*`),
/// each on or off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortFlag {
    /// It learns the addresses it hears (`IFLA_BRPORT_LEARNING`).
    Learning,
    /// Frames to an unknown unicast address flood to it
    /// (`IFLA_BRPORT_UNICAST_FLOOD`).
    UnicastFlood,
    /// Multicast frames flood to it (`IFLA_BRPORT_MCAST_FLOOD`).
    MulticastFlood,
    /// Broadcast frames flood to it (`IFLA_BRPORT_BCAST_FLOOD`).
    BroadcastFlood,
    /// It reaches only ports that are not isolated
    /// (`IFLA_BRPORT_ISOLATED`; Q-199, Q-492).
    Isolated,
    /// A source address is let in only where an entry the bridge did not
    /// learn says it (`IFLA_BRPORT_LOCKED`; 802.1X, Q-448).
    Locked,
    /// A locked port learns a source as locked, for its authenticator to
    /// decide (`IFLA_BRPORT_MAB`; Q-449: never by default).
    Mab,
    /// The bridge answers neighbour solicitations and ARP for it
    /// (`IFLA_BRPORT_NEIGH_SUPPRESS`).
    NeighbourSuppression,
    /// A group is left at once when its one host behind the port leaves
    /// it (`IFLA_BRPORT_FAST_LEAVE`; decision 0085: only where the census
    /// sees one host behind the port).
    FastLeave,
}

impl PortFlag {
    /// Every flag, in the order of the set a port's flags are kept in.
    pub const ALL: [Self; 9] = [
        Self::Learning,
        Self::UnicastFlood,
        Self::MulticastFlood,
        Self::BroadcastFlood,
        Self::Isolated,
        Self::Locked,
        Self::Mab,
        Self::NeighbourSuppression,
        Self::FastLeave,
    ];

    /// The flags a port has as it joins a bridge (`new_nbp`): it learns,
    /// and every kind of frame floods to it.
    pub const JOINED: [Self; 4] = [
        Self::Learning,
        Self::UnicastFlood,
        Self::MulticastFlood,
        Self::BroadcastFlood,
    ];

    /// Its word, as `bridge link set` names it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Learning => "learning",
            Self::UnicastFlood => "flood",
            Self::MulticastFlood => "mcast_flood",
            Self::BroadcastFlood => "bcast_flood",
            Self::Isolated => "isolated",
            Self::Locked => "locked",
            Self::Mab => "mab",
            Self::NeighbourSuppression => "neigh_suppress",
            Self::FastLeave => "fastleave",
        }
    }
}

impl fmt::Display for PortFlag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A bridge's port: its VLANs and its flags, as the reconciler writes them
/// before the port is up.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Port {
    /// The link that is the port: a member of the bridge.
    pub link: InterfaceName,
    /// Its VLANs, where the bridge filters by VLAN; none where not.
    pub vlans: Vlans,
    /// The flags that are to be on; every other is to be off.
    pub on: BTreeSet<PortFlag>,
    /// The most multicast groups it joins, nought for no bound
    /// (`IFLA_BRPORT_MCAST_MAX_GROUPS`).
    pub multicast_groups_most: u32,
}

impl Port {
    /// `link` as a port the plan says nothing more of: no VLAN, and the
    /// flags a port has as it joins a bridge.
    #[must_use]
    pub fn joined(link: InterfaceName) -> Self {
        Self {
            link,
            vlans: Vlans::default(),
            on: PortFlag::JOINED.into_iter().collect(),
            multicast_groups_most: 0,
        }
    }
}
