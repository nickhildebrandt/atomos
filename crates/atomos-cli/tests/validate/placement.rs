// SPDX-License-Identifier: Apache-2.0

//! Where `atomos validate` recommends a home's Management Plane -- a router
//! and the two laptops it serves -- held to its golden copy under
//! tests/golden/placement, a seam of its own.

use super::as_golden;
use super::{as_installed, directory};

/// The flat's project file: `gw` serving `lan` behind `uplink`, which the
/// internet reaches, and two laptops on `lan`, each `instances: one`.
const FLAT: &str = "name: flat\ndomain: flat.example.org\nsites:\n  - name: flat\n    timezone: \
                    Europe/Berlin\n    people: 2\nnetworks:\n  - name: uplink\n    internet: \
                    exposed\n  - name: lan\n    range: 192.168.7.0/24\n    vlan: 7\n    dhcp: \
                    192.168.7.100-192.168.7.200\nmachines:\n  - name: gw\n    instances: one\n  - \
                    name: notebook-1\n    instances: one\n  - name: notebook-2\n    instances: \
                    one\n";

/// The router's file: `lan` served, a way out by `uplink`, and a service of
/// its own -- a reason for the plane whatever networks count as one.
const GW: &str = "networks:\n  - network: lan\n    role: provider\n    socket: \
                  pci-0000:00:10.0\n    tagged: false\n  - network: uplink\n    role: consumer\n    \
                  address: dhcp\n    socket: pci-0000:00:11.0\n    tagged: false\ndns:\n  \
                  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\nservices:\n  \
                  - name: web\n    package: nginx\n    command: [/usr/sbin/nginx]\n";

/// A laptop's file: on `lan` by DHCP, with a desktop session of its
/// person's.
const NOTEBOOK: &str = "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n    \
                        socket: pci-0000:00:10.0\n    tagged: false\nusers:\n  - name: ada\n    \
                        service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n";

/// Verifies: REQ-PLANE-12, REQ-PLANE-17. Technique: partition. Oracle:
/// approved.
pub(super) fn a_home_s_plane_is_recommended_on_its_router_before_the_laptops() {
    // Q-622, "only a desktop should not carry them": the model ranks a
    // desktop session first and the perimeter after it, so the router, on
    // the perimeter, is recommended before the laptops behind it, which
    // people work at. `atomos init`'s writer of every recommended choice
    // writes it; taken out again, `validate` refuses the project naming the
    // router and why. `ATOMOS_BLESS=1` writes the golden copy again, for
    // its diff to be read.
    let goldens = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/placement");
    let temporary = directory("placement-flat");
    let at = temporary.path();
    let project_file = at.join("atomos.project.yaml");
    std::fs::write(&project_file, FLAT).expect("a project");
    for (name, text) in [
        ("gw", GW),
        ("notebook-1", NOTEBOOK),
        ("notebook-2", NOTEBOOK),
    ] {
        std::fs::write(at.join(format!("{name}.atomos.yaml")), text).expect("a machine");
    }
    atomos_config::recommended::write(at).expect("its choices written");
    let written = std::fs::read_to_string(&project_file).expect("the project");
    let planes: Vec<&str> = written
        .lines()
        .filter(|line| line.starts_with("plane:"))
        .collect();
    assert_eq!(
        planes,
        ["plane: gw  # where the atomos Management Plane runs, whole"],
        "{written}"
    );
    let unwritten = written
        .lines()
        .filter(|line| !line.starts_with("plane:"))
        .fold(String::new(), |mut kept, line| {
            kept.push_str(line);
            kept.push('\n');
            kept
        });
    std::fs::write(&project_file, unwritten).expect("the plane taken out");
    let out = as_installed()
        .args(["validate", "gw"])
        .current_dir(at)
        .output()
        .expect("it runs");
    assert!(!out.status.success(), "{}", as_golden(at, &out));
    atomos_testkit::golden::held(goldens.join("router-and-laptops.txt"), as_golden(at, &out));
}
