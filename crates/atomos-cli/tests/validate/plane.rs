// SPDX-License-Identifier: Apache-2.0

//! A home's project -- a router and the two laptops it serves -- validated
//! and held to its golden copies under tests/golden/plane: what `atomos
//! validate` says of its Management Plane, with no reason for one and with
//! a service of the router's own (D-20261229-2348-3), a seam of its own.

use super::{as_golden, atomos, directory};

/// The home's project file: its router serving `lan` behind `uplink`,
/// which the internet reaches, and its two laptops on `lan`.
const HOME: &str = "name: home\ndomain: home.arpa\nsites:\n  - name: flat\n    timezone: \
                    Europe/Berlin\n    people: 2\nnetworks:\n  - name: uplink\n    internet: \
                    exposed\n  - name: lan\n    range: 192.168.1.0/24\n    vlan: 10\n    \
                    dhcp: 192.168.1.100-192.168.1.200\nmachines:\n  - name: router\n    instances: \
                    one\n  - name: laptop-a\n    instances: one\n  - name: laptop-b\n    \
                    instances: one\n";

/// The router's file: `lan` served and a way out by `uplink`, each on a
/// socket of its own.
const ROUTER: &str = "networks:\n  - network: lan\n    role: provider\n    socket: \
                      pci-0000:00:10.0\n    tagged: false\n  - network: uplink\n    role: \
                      consumer\n    address: dhcp\n    socket: pci-0000:00:11.0\n    tagged: \
                      false\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
                      passphrase\n";

/// A laptop's file: on `lan`, its address from the router, and a desktop
/// session of its person's.
const LAPTOP: &str = "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n    \
                      socket: pci-0000:00:10.0\n    tagged: false\nusers:\n  - name: ada\n    \
                      service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n";

/// A service of the router's own: the one reason the home's project then
/// has for a plane.
const SERVICE: &str =
    "services:\n  - name: web\n    package: nginx\n    command: [/usr/sbin/nginx]\n";

/// Verifies: REQ-PLANE-10, REQ-PLANE-17, REQ-PLANE-31. Technique: partition.
/// Oracle: approved.
pub(super) fn a_home_s_router_and_laptops_need_no_plane_until_a_service_asks_one() {
    // D-20261229-2348-3: a router and the laptops it serves are a project
    // without a plane -- `validate` names none, asks none, and says why on
    // the router, what would ask one included; the same home with a service
    // of the router's own is managed, and its plane is asked for, with why
    // and where. `ATOMOS_BLESS=1` writes the golden copies under
    // tests/golden/plane again, for their diff to be read.
    let goldens = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/plane");
    let temporary = directory("plane-home");
    let at = temporary.path();
    std::fs::write(at.join("atomos.project.yaml"), HOME).expect("a project");
    for (name, text) in [
        ("router", ROUTER),
        ("laptop-a", LAPTOP),
        ("laptop-b", LAPTOP),
    ] {
        std::fs::write(at.join(format!("{name}.atomos.yaml")), text).expect("a machine");
    }
    // Every choice written as atomos recommends it, and none of them the
    // plane: the project asks for none.
    atomos_config::recommended::write(at).expect("its choices written");
    // The router keeps its leases in memory, having no pool: acknowledged,
    // as a home's router hands them out anew after a restart.
    let digest = super::digest_said(at, "router", "state-in-memory");
    let router = at.join("router.atomos.yaml");
    let chosen = std::fs::read_to_string(&router).expect("the router");
    std::fs::write(
        &router,
        format!(
            "{chosen}acknowledge:\n  - warning: state-in-memory\n    digest: {digest}\n    \
             because: a home's router hands its leases out anew after a restart\n"
        ),
    )
    .expect("its acknowledgement");
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("the project");
    assert!(
        !project.lines().any(|line| line.starts_with("plane:")),
        "{project}"
    );
    let validated = || {
        atomos()
            .args(["validate", "router"])
            .current_dir(at)
            .output()
            .expect("it runs")
    };
    let home = validated();
    assert!(home.status.success(), "{}", as_golden(at, &home));
    atomos_testkit::golden::held(goldens.join("home.txt"), as_golden(at, &home));
    // The breaker: a service of the router's own, and nothing else
    // changed.
    let written = std::fs::read_to_string(&router).expect("the router");
    std::fs::write(&router, format!("{written}{SERVICE}")).expect("its service");
    let serving = validated();
    assert!(!serving.status.success(), "{}", as_golden(at, &serving));
    atomos_testkit::golden::held(
        goldens.join("home-with-a-service.txt"),
        as_golden(at, &serving),
    );
}
