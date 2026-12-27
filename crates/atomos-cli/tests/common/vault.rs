// SPDX-License-Identifier: Apache-2.0

//! The project of the vault's tests: one machine, `gw`, whose provider's
//! password is in the vault -- `tests/vault.rs`'s, and its claims' oracle's,
//! `tests/vault_claims.rs`.

use super::Workspace;

/// The project of one machine, `gw`, every test's: its provider's line and
/// the internet behind it.
pub(crate) const PROJECT: &str = "name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: wan
    internet: exposed
machines:
  - name: gw
    instances: one
";

/// A directory of this test's own, with a project of one machine in it, `gw`,
/// whose provider's password is in the vault.
pub(crate) fn project_of_gw(name: &str) -> Workspace {
    let at = Workspace::new(&format!("vault-{name}"));
    std::fs::write(at.join("atomos.project.yaml"), PROJECT).expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    pppoe:\n      username: ISP-user\n      \
         password: vault:pppoe-isp\n    socket: pci-0000:00:10.0\n    tagged: false\nvault:\n  \
         unlock: passphrase\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(&at).expect("its choices written");
    at
}
