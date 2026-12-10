// SPDX-License-Identifier: Apache-2.0

//! What the build delivers against what the machine declares.

use indoc::indoc;

use super::accepts;
use crate::common::refusals::expect_contradiction;

#[test]
fn an_artefact_asked_for_twice_is_refused() {
    let c = expect_contradiction("name: gw\noutputs:\n  - uki\n  - uki\n");
    assert!(c.problem.contains("asked for twice"), "{}", c.problem);
    assert_eq!(c.related.len(), 1);
}

#[test]
fn a_network_booted_system_cannot_ship_an_installer() {
    let c = expect_contradiction(indoc! {"
        name: gw
        target: network_boot
        outputs:
          - uki
          - live_installer
    "});
    assert_eq!(c.primary.field, "outputs");
    assert_eq!(c.related[0].field, "target");
    assert!(c.remedy.contains("no installation step"), "{}", c.remedy);
}

#[test]
fn a_network_booted_system_cannot_declare_pools() {
    // Disks are bound to pools by the installer. A machine that boots over
    // the network never runs that step, so the pools stay unassigned.
    let c = expect_contradiction(indoc! {"
        name: gw
        target: network_boot
        storage:
          pools:
            - name: data
              disks: 2
              subvolumes:
                - name: srv
                  path: /srv
    "});
    assert_eq!(c.primary.field, "storage.pools.name");
    assert!(c.remedy.contains("settings file on disk"), "{}", c.remedy);
}

#[test]
fn an_installation_with_pools_and_a_live_medium_is_accepted() {
    accepts(indoc! {"
        name: gw
        target: installation
        storage:
          pools:
            - name: data
              disks: 2
              subvolumes:
                - name: srv
                  path: /srv
        outputs:
          - uki
          - live_installer
    "});
}
