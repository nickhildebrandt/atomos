// SPDX-License-Identifier: Apache-2.0

//! The acceptance tests' administrator's key suspended in the admission
//! register of a project of [`super`]'s before its version installed is
//! built ([`super::Update::Suspended`]): what that version's image carries,
//! and its machine's table of standing locks (decisions 0379 and 0415, as
//! amended 2026-12-31).

use std::path::Path;

use super::super::slotted::Slotted;
use super::super::vaulted::{PASSPHRASE, atomos_typed};
use super::administrator_key;

/// The directory beside a project's file that keeps its admission
/// register, where the project has no plane (decision 0379 item 15).
pub(super) const REGISTER: &str = "atomos.project.register";

/// The acceptance tests' administrator's key suspended in the admission
/// register of the project of `slotted` in `at` -- wired, its
/// administrator admitted, no plane: the register founded by `atomos device
/// admit` of the machine, the administrator's key granted `full` its first
/// act and the machine admitted its second, and the suspension logged
/// after them by a writer of the test's own, with the checkpoint key whose
/// seed the project's vault keeps -- an act no command of atomos makes
/// (decision 0379 item 3: one `full` administrator suspends a key).
pub(super) fn in_its_register(at: &Path, slotted: &Slotted) {
    let identity = at.join(format!("{}.ek.pub", slotted.machine()));
    std::fs::write(
        &identity,
        format!("the public area of {}'s EK", slotted.machine()),
    )
    .expect("its identity");
    let said = atomos_typed(
        &[
            "device".as_ref(),
            "admit".as_ref(),
            "--project".as_ref(),
            at.as_os_str(),
            slotted.machine().as_ref(),
            "--identity".as_ref(),
            identity.as_os_str(),
            "--role".as_ref(),
            "endpoint".as_ref(),
        ],
        &[PASSPHRASE],
    );
    assert!(at.join(REGISTER).join("verifier").exists(), "{said}");
    let administrator = administrator_key();
    let vault = std::fs::read_to_string(at.join("atomos.project.vault")).expect("the vault");
    let opened =
        atomos_vault::project::Vault::open(&vault, &administrator).expect("the vault opens");
    let held = opened.get("register_checkpoint").expect("the seed");
    let seed: [u8; 32] = held.expose_secret().try_into().expect("32 bytes");
    let project = slotted.named.0;
    let signer = atomos_ledger::key::Composite::new(
        &atomos_register::checkpoint::origin(project),
        &atomos_secret::Key::new(Box::new(seed)),
    )
    .expect("the checkpoint key");
    let mut kept = atomos_register::kept::Kept::open(&at.join(REGISTER), signer, project)
        .expect("the register");
    let key = administrator.public().expect("public");
    let suspension = atomos_register::act::Act {
        project: project.to_owned(),
        kind: atomos_register::act::Kind::Suspend,
        id: atomos_register::act::ActId::new().expect("an id"),
        subject: atomos_register::identity::Subject::Administrator,
        about: kept.register().key_id(&key),
        body: atomos_register::act::Body::Bare,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_millis();
    kept.offer(
        suspension.signed(&administrator).expect("signed"),
        u64::try_from(now).expect("a time in range"),
        &atomos_brake::limits::Limits::default(),
    )
    .unwrap_or_else(|why| panic!("the suspension: {}", atomos_error::said(&why)));
    assert_eq!(
        kept.register()
            .administrator(&key)
            .map(|administrator| administrator.standing),
        Some(atomos_register::standing::Standing::Suspended),
        "{said}"
    );
}
