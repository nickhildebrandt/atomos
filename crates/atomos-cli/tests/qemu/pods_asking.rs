// SPDX-License-Identifier: Apache-2.0

//! Where a cluster's pods ask about names (roadmap M5.245), on a running
//! member that asks its resolvers over TLS through a resolver of its own: a
//! cluster of one behind somebody else's router.

use atomos_config::requirements::K3S;
use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::atomos_test::{
    THE_FLAGSHIP_ATTACKS, atomos_test_told, broken_and_mended, image_at_most, prober,
};
use crate::acceptance::building::{PinnedDownload, pinned_in_its_project};
use crate::acceptance::projects::{RESOLVING_MEMBER, with_its_vault};
use crate::acceptance::vaulted::PASSPHRASE;

/// Verifies: REQ-UNBOUND-17, REQ-UNBOUND-6, REQ-BOOT-225. Technique: scenario. Oracle: observation.
///
/// The one server of a cluster, at a static address on a network nobody in
/// the project runs, its resolvers named in its `dns` block and asked over
/// TLS through a resolver of its own, the prober standing as the router and
/// the world behind it (Q-275). Its kubelet reads atomos's resolver file,
/// as the kubelet itself says, never the one k3s's agent writes naming
/// Google's resolvers; the file names the member's own resolver alone, on
/// its address on the office's network, which answers there; and with its
/// resolvers over TLS out of reach the member sends nothing to port 53
/// beyond itself -- what a pod asks reaches no resolver but the member's,
/// which asks as the member asks. On this smallest member, 2 GiB, the
/// kubelet keeps k3s's part of the workload's tasks and bounds each pod at
/// its part of the rest (`k3s:pods_tasks`). Each claim is broken and
/// mended: k3s started without the file, or with no bound of a pod's
/// tasks, and started again as it was. No pod runs yet
/// (no image is pulled until roadmap M5.9 builds the cluster's), so what
/// a pod's own lookup does is the file the kubelet hands it and the
/// resolver that file names.
#[test]
fn a_member_s_pods_are_told_of_its_own_resolver_alone_which_asks_nothing_in_the_clear() {
    // A member of a cluster, which its build's record holds to k3s's share
    // beside the rest of the system: what `atomos test` gives an image and
    // that share, beside the prober.
    let _machines = qemu::declared(
        Machines::of(
            1,
            image_at_most().saturating_add(K3S.share(1) >> 20),
            Display::OF_A_MACHINE,
        )
        .and(prober()),
    );
    let at = workspace();
    let project = with_its_vault(
        RESOLVING_MEMBER,
        &["atomos.project.yaml", "node1.atomos.yaml"],
        &at.join("resolving-member"),
    );
    // k3s's binary pinned in the project's lock list as its module pins
    // the release (decision 0148), from the store every test shares.
    pinned_in_its_project(
        (&project, &at.join("cache")),
        &["node1"],
        &[PinnedDownload {
            name: atomos_modules::k3s::BINARY_NAME,
            pin: atomos_modulekit::download::Pin {
                url: atomos_modules::k3s::BINARY_URL.to_owned(),
                sha256: atomos_modules::k3s::SHA256.to_owned(),
                size: atomos_modules::k3s::SIZE,
            },
            bytes: None,
        }],
    );
    // The world disturbed and the catalogue of exhaustion attacks are the
    // routers' and the flagship's tests' to ask; here, what the member
    // tells its pods and what its resolver sends.
    let (said, passed) = atomos_test_told(
        &project.join("node1.atomos.yaml"),
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--leave-out",
            THE_FLAGSHIP_ATTACKS,
        ],
        &[PASSPHRASE],
    );
    // Everything it said, for whoever reads the run's log.
    println!("{said}");
    assert!(passed, "the claims did not all hold:\n{said}");
    for claim in [
        "k3s:running",
        "k3s:ready",
        "k3s:pods_resolver",
        "k3s:pods_tasks",
        "dns:the_machine_asks_itself",
        "dns:resolves_through_itself",
        "dns:over_tls",
        "dns:nothing_in_the_clear",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
    // The kubelet's division of the workload's tasks on the smallest
    // member, 2 GiB (decision 0152 as amended 2026-12-28), and its breaker:
    // a pod's bound taken away.
    broken_and_mended(
        &said,
        &[
            "k3s:pods_resolver",
            "k3s:pods_tasks",
            "dns:nothing_in_the_clear",
        ],
    );
}

/// Verifies: REQ-NET-703, REQ-NET-811. Technique: scenario. Oracle:
/// observation.
///
/// The same member with the atomos Network Manager in NetworkManager's
/// place (decision 0338): asked what the firewall does with a packet a pod
/// sends from an address that is no pod's of the member, it reads the
/// pods' own addresses k3s's unit wrote, through the file the ruleset
/// includes, and answers one fate that assumes nothing of their set --
/// broken by the file's directory closed to it, mended by opening it; and
/// its way out's default route names BBR as the kernel holds it.
#[test]
fn a_member_whose_links_the_atomos_network_manager_owns_explains_its_pods_packets() {
    // The same member, held to k3s's share as above, beside the prober.
    let _machines = qemu::declared(
        Machines::of(
            1,
            image_at_most().saturating_add(K3S.share(1) >> 20),
            Display::OF_A_MACHINE,
        )
        .and(prober()),
    );
    let at = workspace();
    let project = with_its_vault(
        RESOLVING_MEMBER,
        &["atomos.project.yaml", "node1.atomos.yaml"],
        &at.join("previewed-member"),
    );
    pinned_in_its_project(
        (&project, &at.join("cache")),
        &["node1"],
        &[PinnedDownload {
            name: atomos_modules::k3s::BINARY_NAME,
            pin: atomos_modulekit::download::Pin {
                url: atomos_modules::k3s::BINARY_URL.to_owned(),
                sha256: atomos_modules::k3s::SHA256.to_owned(),
                size: atomos_modules::k3s::SIZE,
            },
            bytes: None,
        }],
    );
    let (said, passed) = atomos_test_told(
        &project.join("node1.atomos.yaml"),
        &at,
        &[
            "--yes",
            "--network-manager-preview",
            "--leave-out",
            "disturbing",
            "--leave-out",
            THE_FLAGSHIP_ATTACKS,
        ],
        &[PASSPHRASE],
    );
    println!("{said}");
    assert!(passed, "the claims did not all hold:\n{said}");
    for claim in [
        "k3s:ready",
        "networks:backend",
        "networks:plan_held",
        "networks:congestion/office",
        "networks:pods_explained",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
    broken_and_mended(
        &said,
        &["networks:pods_explained", "networks:congestion/office"],
    );
}
