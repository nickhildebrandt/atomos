// SPDX-License-Identifier: Apache-2.0

//! What the device vault's tests of the early unit share: an early key and an
//! unlock key to give, the early unit answering at a socket, and the kernel's
//! word on who asks it.

/// An early key, as the early unit derives one from the unlock key that
/// opened a vault.
pub(crate) fn an_early_key() -> atomos_vault::EarlyKey {
    atomos_vault::Vault::create(
        &atomos_secret::SecretBox::new("p".into()),
        atomos_cryptography::password::Cost::FLOOR,
    )
    .and_then(|vault| vault.early_key())
    .expect("derived")
}

/// The unlock key of `byte`s.
pub(crate) fn an_unlock_key(byte: u8) -> atomos_vault::UnlockKey {
    atomos_vault::UnlockKey::unsealed(&[byte; atomos_vault::UNLOCK_KEY]).expect("32 bytes")
}

/// The early unit, answering at `socket` until it has given all it holds or
/// `until`: the unit of the asker read under `processes`, whatever the test
/// says the kernel says of it ([`asking_as`]).
pub(crate) fn early_unit(
    (socket, processes): (&std::path::Path, &std::path::Path),
    key: Option<atomos_vault::EarlyKey>,
    unlock: Option<atomos_vault::UnlockKey>,
    user: u32,
    until: std::time::Instant,
) -> std::thread::JoinHandle<std::io::Result<()>> {
    let _ = std::fs::remove_file(socket);
    let listener = std::os::unix::net::UnixListener::bind(socket).expect("bound");
    let giving = atomos_keyring::early::Giving {
        key,
        unlock,
        user,
        processes: processes.to_owned(),
    };
    std::thread::spawn(move || {
        atomos_keyring::early::serve(
            &listener,
            giving,
            until,
            &mut atomos_journal::Recording::default(),
        )
    })
}

/// Asked of the early unit as `unit` -- in no unit for none --, in the
/// kernel's word as the test's directory `processes` says it.
pub(crate) fn asking_as(processes: &std::path::Path, unit: Option<&str>) {
    let group = unit.map_or_else(
        || "/system.slice".to_owned(),
        |unit| format!("/system.slice/{unit}"),
    );
    atomos_testkit::peers::placed(processes, std::process::id(), &group);
}
