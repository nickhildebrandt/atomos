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
