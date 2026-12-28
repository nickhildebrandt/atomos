// SPDX-License-Identifier: Apache-2.0

//! A unit the boot waits for, and the network (REQ-UPDATE-242).

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Stage};

use crate::common::units::{plain_service, unit_of};

/// Verifies: REQ-UPDATE-242. Technique: scenario. Oracle: specification.
///
/// No unit `multi-user.target` waits for may wait for the network: the
/// refused form beside the form that mends it -- the unit module's
/// refusal, naming the service and the target, nothing written; the
/// mended unit written.
#[test]
fn a_service_the_boot_waits_for_and_ordered_after_the_network_is_refused() {
    let mut waiting = plain_service().at_boot(Stage::MultiUser, "an example");
    waiting.after = vec!["network-online.target".to_owned()];
    let mut rootfs = Rootfs::new();
    let refused = systemd::install(&mut rootfs, systemd::ID, &waiting).expect_err("refused");
    assert!(
        atomos_error::said(&refused).contains(
            "the thing service: it is wanted by multi-user.target, which waits for it, and \
             ordered after network-online.target"
        ),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(rootfs.read("/etc/systemd/system/thing.service").is_none());
    let unit = unit_of(&waiting.waited_for_by_no_target());
    assert!(unit.contains("\nDefaultDependencies=no\n"), "{unit}");
    assert!(
        unit.contains("\nAfter=basic.target network-online.target\n"),
        "{unit}"
    );
}
