// SPDX-License-Identifier: Apache-2.0

//! A fork bomb in a pod of the smallest member of a site's cluster (decision
//! 0152 as amended 2026-12-28, roadmap M5.273 (a)): held at its own bound
//! while the other pods and the API server answer, and said by name; with
//! the bound taken away, the breaker, the pods' group is full and the other
//! pods are refused.

use std::path::{Path, PathBuf};

use atomos_testkit::qemu::workspace;

use crate::acceptance::atomos_test::{THE_FLAGSHIP_ATTACKS, atomos_test_told};
use crate::acceptance::building::{PinnedDownload, pinned_in_its_project};
use crate::acceptance::projects::{RESOLVING_MEMBER, with_its_vault};
use crate::acceptance::vaulted::PASSPHRASE;

/// The tag of the image the test builds, as its program imports it.
const IMAGE: &str = "atomos.test/podtasks:1";

/// The program in `at`, built from its one file by `rustc` alone:
/// optimised, linked statically, as it runs in an image of nothing else,
/// and refused for any warning.
fn program(at: &Path) -> PathBuf {
    let built = at.join("podtasks");
    let out = atomos_testkit::run::command("rustc")
        .args([
            "--edition",
            "2024",
            "-D",
            "warnings",
            "-C",
            "opt-level=2",
            "-C",
            "target-feature=+crt-static",
            "-C",
            "panic=abort",
            "-C",
            "strip=symbols",
            "-o",
        ])
        .arg(&built)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/qemu/pods_bombed/podtasks.rs"))
        .output()
        .expect("rustc runs");
    assert!(
        out.status.success(),
        "rustc built no program: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    built
}

/// A tar archive of `files`, each a name, its bytes and its permission
/// bits, written by atomos's own writer as Docker's archive of an image and
/// its one layer are read: ustar, every member root's and dated the epoch,
/// in the order of their names, so that the same files make the same bytes.
fn tar(mut files: Vec<(&str, Vec<u8>, u32)>) -> Vec<u8> {
    files.sort_by_key(|(name, _, _)| *name);
    let mut writer =
        atomos_archive::tar::Writer::new(Vec::new(), atomos_archive::tar::Format::Ustar);
    for (name, bytes, mode) in &files {
        let size = u64::try_from(bytes.len()).expect("a member's size");
        let header = atomos_archive::tar::Header {
            mode: *mode,
            ..atomos_archive::tar::Header::file(name.as_bytes(), size)
        };
        writer
            .put(&header, &mut bytes.as_slice())
            .expect("a member written");
    }
    writer.finish().expect("the archive's end written")
}

/// Docker's archive of an image of `program` alone at `/podtasks`, tagged
/// [`IMAGE`], which `k3s ctr images import` reads.
fn image(at: &Path, program: &Path) -> PathBuf {
    let layer = tar(vec![(
        "podtasks",
        std::fs::read(program).expect("the program"),
        0o755,
    )]);
    let digest = hex::encode(atomos_cryptography::digest::content(&layer));
    let config = format!(
        "{{\"architecture\":\"amd64\",\"os\":\"linux\",\"config\":{{\"Entrypoint\":\
         [\"/podtasks\",\"hold\"]}},\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":\
         [\"sha256:{digest}\"]}}}}"
    );
    let manifest = format!(
        "[{{\"Config\":\"config.json\",\"RepoTags\":[\"{IMAGE}\"],\"Layers\":[\"layer.tar\"]}}]"
    );
    let archive = at.join("podtasks.tar");
    std::fs::write(
        &archive,
        tar(vec![
            ("config.json", config.into_bytes(), 0o644),
            ("layer.tar", layer, 0o644),
            ("manifest.json", manifest.into_bytes(), 0o644),
        ]),
    )
    .expect("the archive");
    archive
}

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
/// and takes it away again.
#[test]
fn a_fork_bomb_in_a_pod_is_held_at_its_bound_while_the_other_pods_and_k3s_answer() {
    let at = workspace();
    let project = with_its_vault(
        RESOLVING_MEMBER,
        &["atomos.project.yaml", "node1.atomos.yaml"],
        &at.join("resolving-member"),
    );
    let program = program(&at);
    std::fs::copy(&program, project.join("podtasks")).expect("the program handed");
    std::fs::copy(image(&at, &program), project.join("podtasks.tar")).expect("the image handed");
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
    for test in [
        "tests:pods-bounded/1",
        "tests:pods-bounded/2",
        "tests:pods-unbounded",
        "k3s:pods_tasks",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {test} [")),
            "{test} did not hold:\n{said}"
        );
    }
}
