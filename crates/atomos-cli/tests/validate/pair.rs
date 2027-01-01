// SPDX-License-Identifier: Apache-2.0

//! A router pair validated: refused where it would be built, by the
//! pair's name, by a member's and among every machine of its project,
//! until what holds its addresses is built (decision 0128), a seam of its
//! own.

use super::{atomos, directory};

/// A router pair's project refused by `atomos validate`, by the pair's
/// name, by a member's and whole, until roadmap M21.11 and M5.5 are built.
pub(super) fn a_router_pair_is_refused_until_something_holds_its_addresses() {
    // Decision 0128: a pair's members are read and assembled, and refused
    // where they would be built -- the VRRP engine that holds the pair's
    // virtual addresses is not built yet (roadmap M21.11), nor the
    // failover gated on it (M5.5) -- by the pair's name, by a member's, and
    // among every machine of the project.
    let temporary = directory("pair");
    let at = temporary.path();
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    \
         range: 192.168.10.0/24\n    vlan: 10\n    subdomain: lan\n    dhcp: \
         192.168.10.100-192.168.10.200\nmachines:\n  - name: gw\n    instances: pair\n  - name: \
         desk\n    instances: one\nplane: desk\n",
    )
    .expect("a project");
    for (name, text) in [
        (
            "gw",
            "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    role: \
             consumer\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
             passphrase\n",
        ),
        (
            "desk",
            "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n",
        ),
    ] {
        let file = at.join(format!("{name}.atomos.yaml"));
        std::fs::write(&file, text).expect("a machine");
        atomos_config::recommended::write(&file).expect("its choices written");
    }
    for arguments in [&["gw"][..], &["gw-b"], &[]] {
        let out = atomos()
            .args(["validate"])
            .args(arguments)
            .current_dir(at)
            .output()
            .expect("run");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!out.status.success(), "{arguments:?}: {said}");
        assert!(
            said.contains("machines.instances")
                && said.contains("roadmap M21.11")
                && said.contains("roadmap M5.5")
                && said.contains("atomos.project.yaml"),
            "{arguments:?}: {said}"
        );
    }
}
