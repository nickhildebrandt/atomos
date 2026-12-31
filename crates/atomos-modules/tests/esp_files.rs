// SPDX-License-Identifier: Apache-2.0

//! The machine's files on the ESP as the ESP's machine record names them
//! (decision 0304 §3): each label of `atomos_machine_record::entry::File`
//! the path the file's owner gives it. Here, because this crate reaches
//! every owner -- the image's writer, the installer, the pools' model, the
//! keyring, PID 1, the configuration and the updater -- and the record's
//! crate, beneath them all, reaches none.

use atomos_machine_record::entry::File;
use atomos_machine_record::handed;

/// `path` from the volume's root: the owners that name a file where the
/// running machine finds it give it below the ESP's mount, `/efi`.
fn on_the_esp(path: &'static str) -> &'static str {
    path.strip_prefix(atomos_image_names::ESP)
        .and_then(|path| path.strip_prefix('/'))
        .unwrap_or_else(|| panic!("{path} is below {}", atomos_image_names::ESP))
}

/// Verifies: REQ-BOOT-253. Technique: partition (every file the record
/// keeps). Oracle: specification (each owner's constant: the path its
/// writer writes the file at).
#[test]
fn each_file_the_record_keeps_is_labelled_with_the_path_its_owner_gives_it() {
    // The vault's wraps lie beside its seal, under the names the device's
    // installation writes them by and PID 1 hands them on by.
    let seal = on_the_esp(atomos_keyring::sealed::SEALED);
    let (vault, _) = seal.rsplit_once('/').expect("the seal's directory");
    let owners = [
        (File::MachineId, atomos_boot_disk::esp::ID_FILE.to_owned()),
        // The writer's spelling: the pools' model reads it in another case,
        // which FAT finds alike.
        (
            File::Members,
            atomos_boot_disk::disk::MEMBERS_FILE.to_owned(),
        ),
        // The pools' model names its record within atomos's own directory.
        (
            File::Pools,
            format!(
                "{}/{}",
                atomos_image_names::ESP_DIRECTORY,
                atomos_pool_members::record::FILE
            ),
        ),
        (
            File::Settings,
            atomos_installer::install::SETTINGS_ON_THE_ESP.to_owned(),
        ),
        (File::VaultSeal, seal.to_owned()),
        (File::VaultMaster, format!("{vault}/{}", handed::MASTER)),
        (File::VaultEscrow, format!("{vault}/{}", handed::ESCROW)),
        (
            File::VaultUnlock,
            on_the_esp(atomos_config::schema::vault::WRAPPED).to_owned(),
        ),
        (
            File::SshHostKey,
            atomos_init_interface::sealed_key::HOST_KEY
                .sealed
                .to_owned(),
        ),
        (File::UpdateRefused, atomos_update::esp::REFUSED.to_owned()),
        (File::UpdatePrefix, atomos_update::esp::PREFIX.to_owned()),
    ];
    assert_eq!(
        owners.iter().map(|(file, _)| *file).collect::<Vec<_>>(),
        File::ALL,
        "every file, once"
    );
    for (file, owner) in &owners {
        assert_eq!(file.tree(), owner, "{file:?}");
        assert!(
            file.tree()
                .starts_with(&format!("{}/", atomos_image_names::ESP_DIRECTORY)),
            "{file:?} in atomos's own directory"
        );
    }
    // The seal as the configuration names it, and the members' list as its
    // reader spells it: the same files.
    assert_eq!(on_the_esp(atomos_config::schema::vault::SEALED), seal);
    assert!(
        on_the_esp(atomos_pool_members::members::FILE)
            .eq_ignore_ascii_case(atomos_boot_disk::disk::MEMBERS_FILE)
    );
}
