// SPDX-License-Identifier: Apache-2.0

//! A router's defaults the kernel is asked for (REQ-SEC-284): written on
//! every image, and each asked of the running kernel where the machine
//! serves a network.

use crate::common::build;
use crate::common::files::text;
use crate::common::sandboxes::Nothing;
use crate::provider;

/// Verifies: REQ-SEC-284. Technique: partition, a machine that serves no
/// network and one that does. Oracle: specification (RFC 2644: no
/// directed broadcast forwarded; RFC 1812 4.3.2.8 and RFC 4443 2.4 (f):
/// ICMP errors to one destination a second apart at most, over either
/// family -- the kernel's own values, written so that each is asked of the
/// running kernel).
#[test]
fn every_image_holds_the_router_s_defaults_the_kernel_is_asked_for() {
    for image in [
        build("", &Nothing),
        crate::common::build_config(&provider(), &Nothing),
    ] {
        let settings = text(&image, "/etc/sysctl.d/90-atomos.conf");
        for wanted in [
            "net.ipv4.conf.all.bc_forwarding = 0",
            "net.ipv4.icmp_ratelimit = 1000",
            "net.ipv6.icmp.ratelimit = 1000",
        ] {
            assert!(
                settings.contains(wanted),
                "{wanted} is missing:\n{settings}"
            );
        }
    }
    let asked: Vec<String> = atomos_config::expectations::derive(&provider())
        .into_iter()
        .map(|claim| claim.id)
        .filter(|id| {
            [
                "hardening:broadcasts/forwarded",
                "hardening:icmp/ratelimit",
                "hardening:icmp/ratelimit/ipv6",
            ]
            .contains(&id.as_str())
        })
        .collect();
    assert_eq!(asked.len(), 3, "{asked:?}");
}
