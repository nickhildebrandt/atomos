// SPDX-License-Identifier: Apache-2.0

//! The projects `atomos validate`'s tests read, written into a directory
//! of each test's own.

/// A project of a router and a server, written into a directory of its own:
/// one of each test's, which `test` names. The router acknowledges its
/// state in memory, by the digest its stop says.
pub(super) fn office_project(test: &str) -> tempfile::TempDir {
    let temporary = tempfile::Builder::new()
        .prefix(&format!("atomos-project-{test}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let router = "networks:\n  - network: lan\n    role: provider\n    socket: pci-0000:00:10.0\n    \
                  tagged: false\n  - network: uplink\n    role: consumer\n    address: dhcp\n    \
                  socket: pci-0000:00:11.0\n    tagged: false\ndns:\n  upstream: [9.9.9.9, \
                  149.112.112.112]\nvault:\n  unlock: passphrase\n";
    for (file, text) in [
        (
            "atomos.project.yaml",
            "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    range: 192.168.10.0/24\n    \
             vlan: 10\nmachines:\n  - name: gw\n    instances: one\n  - name: files\n    \
             instances: one\n",
        ),
        ("gw.atomos.yaml", router),
        (
            "files.atomos.yaml",
            "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.5\n    \
             socket: pci-0000:00:10.0\n    tagged: false\n",
        ),
    ] {
        std::fs::write(at.join(file), text).expect("written");
    }
    atomos_config::recommended::write(at).expect("its choices written");
    let digest = super::digest_said(at, "gw", "state-in-memory");
    let gw = std::fs::read_to_string(at.join("gw.atomos.yaml")).expect("written");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        format!(
            "{gw}acknowledge:\n  - warning: state-in-memory\n    digest: {digest}\n    because: \
             the router fetches its feeds again at every start\n"
        ),
    )
    .expect("written");
    temporary
}
