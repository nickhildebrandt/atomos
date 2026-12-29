// SPDX-License-Identifier: Apache-2.0

//! A fork bomb in a pod of the smallest member of a site's cluster (decision
//! 0152 as amended 2026-12-28, roadmap M5.273 (a)): held at its own bound
//! while the other pods and the API server answer, and said by name; with
//! the bound taken away, the breaker, the pods' group is full and the other
//! pods are refused.

use atomos_config::requirements::K3S;
use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::atomos_test::{
    THE_FLAGSHIP_ATTACKS, atomos_test_told, image_at_most, prober,
};
use crate::acceptance::building::{PinnedDownload, pinned_in_its_project};
use crate::acceptance::pod_image;
use crate::acceptance::projects::{RESOLVING_MEMBER, with_its_vault};
use crate::acceptance::vaulted::PASSPHRASE;

/// The tag of the image the test builds, as its program imports it.
const IMAGE: &str = "atomos.test/podtasks:1";

/// The program the image runs, a file below the crate.
const PROGRAM: &str = "tests/programs/podtasks.rs";

/// The tests of the operator's own the member is given: the bombs bounded,
/// then their pod said by name in the watch's journal, as steps (decision
/// 0277 §3); and the breaker, the bound taken away.
const TESTS: &str = "tests:\n  \
                     - name: pods-bounded\n    steps:\n      \
                     - command: [/run/podtasks-bounded, bounded]\n        timeout: 10min\n        \
                     files:\n          - from: ./podtasks\n            \
                     to: /run/podtasks-bounded\n            mode: \"0755\"\n          \
                     - from: ./podtasks.tar\n            \
                     to: /run/podtasks-bounded.tar\n            mode: \"0644\"\n      \
                     - journal: atomos-pod-tasks.service\n        \
                     message_id: 0df982d503c34f99911f780af2af6792\n        \
                     contains: \"the pod default/bomb-a reached its bound of \"\n  \
                     - name: pods-unbounded\n    \
                     command: [/run/podtasks-unbounded, unbounded]\n    \
                     timeout: 10min\n    files:\n      - from: ./podtasks\n        \
                     to: /run/podtasks-unbounded\n        mode: \"0755\"\n      \
                     - from: ./podtasks.tar\n        to: /run/podtasks-unbounded.tar\n        \
                     mode: \"0644\"\n";

/// Verifies: REQ-BOOT-225, REQ-BOOT-226. Technique: scenario. Oracle: observation.
///
/// The smallest member a site's cluster takes, 2 GiB, a cluster of one,
/// given an image the test builds and hands it -- one static program,
/// imported into k3s's containerd and its pause image too, so that no
/// registry is asked. Two pods start processes without end at once beside a
/// server pod: each is refused at its own bound, a quarter of the pods'
/// group, and said by name in the member's journal; the server still
/// starts a child for every request, a third pod still starts and answers,
/// and the API server is ready. The breaker takes a pod's bound away (the
/// kubelet's `pod-max-pids=-1`) and starts k3s again: one bomb then fills
/// the pods' group and the server is refused its child, while the API
/// server, k3s's own kept, still answers. Each test lays what it changes
/// and takes it away again. The watch that says the pod runs under its own
/// profile, enforced, loaded before it (D-20261230-1133 as amended
/// 2026-12-30 18:50, its named exception).
#[test]
fn a_fork_bomb_in_a_pod_is_held_at_its_bound_while_the_other_pods_and_k3s_answer() {
    // The smallest member, held to k3s's share as its build's record says,
    // beside the prober: what `atomos test` gives it.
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
    let program = pod_image::program(&at, PROGRAM, "podtasks");
    std::fs::copy(&program, project.join("podtasks")).expect("the program handed");
    std::fs::copy(
        pod_image::image(&program, IMAGE, &["hold"]),
        project.join("podtasks.tar"),
    )
    .expect("the image handed");
    let node = project.join("node1.atomos.yaml");
    let written = std::fs::read_to_string(&node).expect("the member's file");
    std::fs::write(&node, format!("{written}\n{TESTS}")).expect("the member's tests");
    // k3s's binary pinned in the project's lock list as its module pins the
    // release (decision 0148), from the store every test shares.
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
    // The world disturbed, the claims' breakers and the catalogue of
    // exhaustion attacks are the other tests' of this member; here, the
    // pods' tasks.
    let (said, passed) = atomos_test_told(
        &node,
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--leave-out",
            "breaking",
            "--leave-out",
            THE_FLAGSHIP_ATTACKS,
        ],
        &[PASSPHRASE],
    );
    // Everything it said, for whoever reads the run's log.
    println!("{said}");
    assert!(passed, "the claims did not all hold:\n{said}");
    // The watch's unit runs under its own profile, enforced and loaded
    // before it (the named exception of D-20261230-1133 as amended
    // 2026-12-30 18:50): the pod it said, it said confined.
    let unit = atomos_config::project::POD_TASKS_UNIT;
    let profile = unit.trim_end_matches(".service");
    for test in [
        "tests:pods-bounded/1".to_owned(),
        "tests:pods-bounded/2".to_owned(),
        "tests:pods-unbounded".to_owned(),
        "k3s:pods_tasks".to_owned(),
        format!("hardening:apparmor/enforced/{profile}"),
        format!("hardening:apparmor/loaded_before/{unit}"),
    ] {
        assert!(
            said.contains(&format!("\u{2713} {test} [")),
            "{test} did not hold:\n{said}"
        );
    }
}
