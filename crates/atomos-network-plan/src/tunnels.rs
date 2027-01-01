// SPDX-License-Identifier: Apache-2.0

//! Where a tunnel's routes live (attack-r7-1, `TunnelVision`,
//! CVE-2024-3661): each tunnel of a machine in a routing table of its own,
//! asked by a rule before `main`, by its place among the machine's tunnels
//! in the order of their interfaces' names. The one place the numbers are
//! made: both writers of a tunnel's routing read them -- the profile
//! NetworkManager reads and this plan, `atomos_settings` -- and the claims
//! that ask the kernel which table answered, `atomos_config`.

/// Where the routing tables of a machine's tunnels begin, the first tunnel's
/// this, the next the next: above the 255 a table id was once limited to,
/// and so clear of `main`, `local` and `default`; clear of the ways out's
/// places (`atomos_config::schema::networks::ROUTE_TABLES`, 1,000, and a
/// byte), the learnt networks' ([`crate::LEARNT_TABLES`], 2,000, and
/// [`crate::LEARNT_AT_MOST`]), and of every table
/// k3s, its embedded kube-router and flannel use on a member, which keep
/// their routes in `main` (docs/modules/networks.md).
pub const TUNNEL_TABLES: u32 = 3_000;

/// Where the rules that ask the tunnels' tables begin, the first tunnel's
/// this, the next the next: after the claims' breakers' rules at priority 1,
/// and before `main` (32,766) -- so before every table a DHCP lease's route
/// can be in: `main` for a machine's one way out, a learnt network's after
/// it ([`crate::RULE_LEARNT`], 32,800) or, on NetworkManager's path, before
/// it ([`crate::RULE_ASIDE`], 32,500), a way out's place's from 33,000.
/// Clear of the
/// rules k3s writes, which are none.
pub const RULE_TUNNELS: u32 = 31_000;

/// How many tunnels a machine routes by tables of their own: a thousand,
/// which keeps every tunnel's rule before `main` and every table below the
/// next thousand.
pub const TUNNELS_AT_MOST: u32 = 1_000;

/// The priority of the rule that asks `main`, which the kernel writes in
/// every namespace.
pub(crate) const RULE_MAIN: u32 = 32_766;

// The last tunnel's rule is asked before `main`, and so before every table a
// lease's route can be in.
const _: () = assert!(RULE_TUNNELS + TUNNELS_AT_MOST <= RULE_MAIN);

/// The place of the tunnel `interface` among the machine's tunnels
/// `interfaces`, from 0: in the order of their names, whatever order they
/// are declared in -- how many of the others' names come before its own.
/// None for an interface that is not among them.
#[must_use]
pub fn tunnel_place<'a>(
    interfaces: impl IntoIterator<Item = &'a str> + Clone,
    interface: &str,
) -> Option<usize> {
    interfaces
        .clone()
        .into_iter()
        .any(|named| named == interface)
        .then(|| {
            interfaces
                .into_iter()
                .filter(|named| *named < interface)
                .count()
        })
}

/// The table of the tunnel at `place` and the priority of the rule that
/// asks it: [`TUNNEL_TABLES`] and [`RULE_TUNNELS`], each and the place.
/// None for a place past [`TUNNELS_AT_MOST`], whose rule would be asked
/// after `main`.
#[must_use]
pub fn tunnel_routing(place: usize) -> Option<(u32, u32)> {
    u32::try_from(place)
        .ok()
        .filter(|place| *place < TUNNELS_AT_MOST)
        .map(|place| (TUNNEL_TABLES + place, RULE_TUNNELS + place))
}

#[cfg(test)]
mod tests {
    use super::{RULE_TUNNELS, TUNNEL_TABLES, TUNNELS_AT_MOST, tunnel_place, tunnel_routing};

    #[test]
    fn a_tunnel_s_place_is_by_its_name_whatever_order_it_is_declared_in() {
        let declared = ["wg-site", "ber-ham", "vpn"];
        assert_eq!(tunnel_place(declared, "ber-ham"), Some(0));
        assert_eq!(tunnel_place(declared, "vpn"), Some(1));
        assert_eq!(tunnel_place(declared, "wg-site"), Some(2));
        assert_eq!(tunnel_place(["vpn", "ber-ham", "wg-site"], "vpn"), Some(1));
        assert_eq!(tunnel_place(declared, "elsewhere"), None);
        assert_eq!(tunnel_place([], "vpn"), None);
    }

    #[test]
    fn the_thousandth_tunnel_is_tabled_and_the_next_is_not() {
        assert_eq!(tunnel_routing(0), Some((TUNNEL_TABLES, RULE_TUNNELS)));
        let last = usize::try_from(TUNNELS_AT_MOST - 1).expect("a place");
        assert_eq!(
            tunnel_routing(last),
            Some((
                TUNNEL_TABLES + TUNNELS_AT_MOST - 1,
                RULE_TUNNELS + TUNNELS_AT_MOST - 1
            ))
        );
        assert_eq!(tunnel_routing(last + 1), None);
        assert_eq!(tunnel_routing(usize::MAX), None);
    }
}
