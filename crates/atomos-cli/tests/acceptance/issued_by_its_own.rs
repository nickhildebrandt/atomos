// SPDX-License-Identifier: Apache-2.0

//! What a machine that serves time holds of the project's authority, read
//! in the vault it booted with: an intermediate of its own, issued by the
//! project's root, and never the root's key (decision 0392, Q-485). The
//! booted machine's keyring issues its NTS server's certificate from that
//! intermediate and no other (the claim `time:nts_given`, read on its disk),
//! so what a client trusting the root alone was served came from it.

use std::path::Path;

use super::kept::machine_own;

/// The vault `machine` booted with -- the one its compartment of the
/// project's vault in `project` keeps, which the build's witness binds the
/// image's to (REQ-VAULT-235) -- holds one intermediate, named
/// `ca_issuing_<machine>`, which is the one the project's keys directory
/// shows and is issued by the project's root, and holds no root: the root is
/// the administrators' vault's alone (Q-485).
pub(crate) fn holds_its_intermediate_alone(project: &Path, machine: &str) {
    let (written, passphrase) = machine_own(project, machine);
    let opened = atomos_vault::Vault::open(
        &written,
        &atomos_secret::SecretBox::from(passphrase.into_boxed_str()),
    )
    .expect("the machine's vault opens");
    let root = std::fs::read_to_string(project.join("atomos.project.keys/ca-root.crt"))
        .expect("the project's root");
    let read = atomos_cryptography::certificate::Certificate::read_pem;
    let mut issuing = Vec::new();
    for name in atomos_vault::Vault::names(&written).expect("its names") {
        let entry = opened.get(&name).expect("held");
        assert!(
            atomos_pki::authority::Root::read(entry.expose_secret())
                .ok()
                .and_then(|read| read.certificate().ok())
                .is_none_or(|certificate| certificate != root),
            "{machine}'s vault holds the project's root as {name}"
        );
        if let Ok(issued) = atomos_pki::authority::Issued::read(entry.expose_secret()) {
            let shown = std::fs::read_to_string(
                project.join(format!("atomos.project.keys/ca-issuing-{machine}.crt")),
            )
            .expect("the intermediate's public part");
            let certificate = read(issued.certificate().as_bytes()).expect("its certificate");
            assert_eq!(
                certificate.der().expect("der"),
                read(shown.as_bytes()).expect("shown").der().expect("der"),
                "{name} is the intermediate the keys directory shows"
            );
            assert!(
                certificate
                    .signed_by(&read(root.as_bytes()).expect("the root"))
                    .expect("their names and the root's key read"),
                "{name} is issued by the project's root"
            );
            issuing.push(name);
        }
    }
    assert_eq!(issuing, [format!("ca_issuing_{machine}")]);
}
