// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BUILD-762, REQ-BUILD-763. Technique: fuzz. Oracle: no
//! input crashes or hangs lifting (§7: every parser boundary).
//!
//! What a program action left, as the build lifts it (roadmap M15.95,
//! decision 0326 points 13, 14 and 18): the input's bytes laid as a file at
//! each place a kind of lifting's table reads -- the accounts' databases,
//! a unit, a drop-in, a kernel parameter's, a module's and
//! systemd-tmpfiles' files, a udev rule, an environment file, the
//! loader's search path, a file of the action's own -- and lifted over a
//! tree of its own, the tree granted and not: lifted or refused, never a
//! panic; what is lifted carries the action's provenance, and what is kept
//! lies within the action's claim, is held, or was granted the tree.
//!
//! Checksums: none.

use std::collections::BTreeSet;

use atomos_composition::resource::Output;
use atomos_composition::{Frame, Provenance};
use atomos_engine::lifting::secrets::Granted;
use atomos_engine::lifting::{Action, Surroundings, lift};
use atomos_engine::sandbox::Changes;
use atomos_modulekit::rootfs::{Entry, Rootfs};
use atomos_objects::{Name, NormalPath};

/// Each place a kind of lifting's table reads, and one of the action's own.
const PLACES: [&str; 15] = [
    "etc/passwd",
    "etc/group",
    "etc/systemd/system/a.service",
    "etc/systemd/system/a.service.d/b.conf",
    "etc/systemd/journald.conf.d/b.conf",
    "etc/sysctl.d/a.conf",
    "etc/modules-load.d/a.conf",
    "etc/modprobe.d/a.conf",
    "etc/tmpfiles.d/a.conf",
    "etc/udev/rules.d/a.rules",
    "etc/environment",
    "etc/ld.so.conf.d/a.conf",
    "usr/local/lib/sysctl.d/a.conf",
    "opt/example/a",
    "opt/example/a.pyc",
];

/// The tree before the action: root's account and group alone.
#[expect(
    clippy::disallowed_methods,
    reason = "a layer as the sandbox reads it back, systemd's directories open to it, as lifting is handed one (ci/owners.tsv)"
)]
fn tree(entries: Vec<(&str, Entry)>) -> Option<Rootfs> {
    Rootfs::seeded(
        entries
            .into_iter()
            .map(|(key, entry)| (key.to_owned(), entry))
            .collect(),
    )
    .ok()
}

/// One run: the input laid at every place in turn, and lifted.
fn exercise(data: &[u8]) {
    let (Some(below), Ok(module), Ok(instance), Ok(claimed)) = (
        tree(vec![
            (
                "etc/passwd",
                Entry::file("root:x:0:0:root:/root:/bin/bash\n", 0o644),
            ),
            ("etc/group", Entry::file("root:x:0:\n", 0o644)),
        ]),
        Name::read("fuzz"),
        Name::read("lift"),
        NormalPath::read("/opt/example"),
    ) else {
        return;
    };
    let provenance = Provenance::new(Frame { module, instance });
    let outputs = BTreeSet::from([Output::Subtree(claimed.clone())]);
    let secrets = [Granted {
        name: "fuzz",
        bytes: b"secret",
    }];
    let build_host = BTreeSet::from(["6.12.0-fuzz".to_owned()]);
    let surroundings = Surroundings {
        build_host: &build_host,
        pools: &[],
    };
    for (place, writes_tree) in PLACES
        .into_iter()
        .flat_map(|place| [(place, false), (place, true)])
    {
        let action = Action {
            provenance: &provenance,
            program: &claimed,
            outputs: &outputs,
            writes_tree,
            secrets: &secrets,
        };
        let Some(kept) = tree(vec![(place, Entry::file(data, 0o644))]) else {
            continue;
        };
        let changes = Changes {
            gone: Vec::new(),
            kept,
        };
        if let Ok(lifted) = lift(&changes, &below, &action, &surroundings) {
            assert!(
                lifted
                    .observed
                    .iter()
                    .all(|observed| observed.provenance == provenance)
            );
            for key in lifted.kept.keys() {
                let within =
                    NormalPath::read(&format!("/{key}")).is_ok_and(|path| path.within(&claimed));
                let held = lifted
                    .findings
                    .iter()
                    .any(|finding| finding.subject.as_deref() == Some(format!("/{key}").as_str()));
                assert!(
                    within || held || writes_tree,
                    "/{key} kept outside the claim, unheld"
                );
            }
            let _ = lifted.summary();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
