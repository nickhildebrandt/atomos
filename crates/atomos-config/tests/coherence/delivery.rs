// SPDX-License-Identifier: Apache-2.0

//! What the build delivers against what the machine declares.

use indoc::indoc;

use super::accepts;
use crate::common::refusals::expect_contradiction;

#[test]
fn an_artefact_asked_for_twice_is_refused() {
    let c = expect_contradiction("outputs:\n  - raw\n  - raw\n");
    assert!(c.problem.contains("asked for twice"), "{}", c.problem);
    assert_eq!(c.related.len(), 1);
}

#[test]
fn an_installation_with_pools_and_no_outputs_is_accepted() {
    // Its UKI follows from the target; its disks and its installer medium
    // are the installer's (decision 0133).
    accepts(indoc! {"
        target: installation
        pools:
          - name: data
            disks: 2
            datasets:
              - name: srv
                path: /srv
    "});
}

#[test]
fn an_installation_asked_for_a_raw_disk_is_refused_as_a_virtual_machine_s() {
    let c = expect_contradiction("outputs: [raw]\n");
    assert!(c.problem.contains("not virtual"), "{}", c.problem);
    assert!(c.remedy.contains("atomos installer write"), "{}", c.remedy);
    assert!(c.remedy.contains("decision 0133"), "{}", c.remedy);
}
