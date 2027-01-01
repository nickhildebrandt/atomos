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
    project_of(name, PROJECT)
}

/// [`project_of_gw`], the project's plane written on `gw`: a project that
/// admits several administrators, as one without a plane has one
/// (D-20261229-2152-16).
pub(crate) fn project_of_gw_with_a_plane(name: &str) -> Workspace {
    project_of(name, &format!("{PROJECT}plane: gw\n"))
}

/// A directory of this test's own, `name`, with the project's file
/// `project` and `gw`'s file in it, every choice the two leave out written.
fn project_of(name: &str, project: &str) -> Workspace {
    let at = Workspace::new(&format!("vault-{name}"));
    std::fs::write(at.join("atomos.project.yaml"), project).expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: wan\n    pppoe:\n      username: ISP-user\n      \
         password: vault:pppoe-isp\nvault:\n  unlock: passphrase\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(&at).expect("its choices written");
    at
}
