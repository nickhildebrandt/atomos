// SPDX-License-Identifier: Apache-2.0

//! The vault's project shaped for a test: given a domain, a tunnel, or a
//! network the updates are pushed on.

use std::path::Path;

use crate::common::vault::PROJECT;

/// A network devices reach through a tunnel, whose end is the machine that
/// provides it: only for a test whose `gw` provides it, as a tunnel no
/// machine ends is refused.
pub(crate) const TUNNEL: &str = "  - name: vpn
    range: 10.99.0.0/24
    wireguard:
      peers:
        - name: sensor-hall
          address: 10.99.0.2
          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
";

/// `machine`'s file in `at` given `updates.reachable_from: [network]`, once
/// the project admits an administrator, who alone makes the field apply:
/// the network nobody of the project runs that the machine is on, which
/// nothing recommends for the receiver of pushed versions (decision 0098),
/// in place of what its file wrote.
pub(crate) fn pushed_on(at: &Path, machine: &str, network: &str) {
    let file = at.join(format!("{machine}.atomos.yaml"));
    let text: String = std::fs::read_to_string(&file)
        .expect("the machine")
        .lines()
        .filter(|line| !line.starts_with("updates:"))
        .flat_map(|line| [line, "\n"])
        .collect();
    std::fs::write(
        &file,
        format!("{text}updates:\n  reachable_from: [{network}]\n"),
    )
    .expect("named");
    atomos_config::recommended::write(at).expect("its choices written");
}

/// The project given a domain: what an internal CA vouches for, and what a
/// machine keeps pointing at itself.
pub(crate) fn with_domain(at: &Path) {
    std::fs::write(
        at.join("atomos.project.yaml"),
        PROJECT.replacen(
            "name: office\n",
            "name: office\ndomain: office.example.com\n",
            1,
        ),
    )
    .expect("a project with a domain");
    atomos_config::recommended::write(at).expect("its choices written");
}

/// The project given [`TUNNEL`], its last network, for a `gw` that provides
/// `vpn`.
pub(crate) fn with_a_tunnel(at: &Path) {
    let path = at.join("atomos.project.yaml");
    let project = std::fs::read_to_string(&path).expect("its project");
    std::fs::write(
        &path,
        project.replacen("machines:\n", &format!("{TUNNEL}machines:\n"), 1),
    )
    .expect("a project with a tunnel");
    atomos_config::recommended::write(at).expect("its choices written");
}
