// SPDX-License-Identifier: Apache-2.0

//! atomos-keyring started on what it keeps with no room left
//! (`atomos_testkit::full_place`, startsonfullplace): each place it keeps
//! laid while there is room, filled to its last block and its last name,
//! and the program started on it and asked one thing it holds -- its rows
//! of the kit's table, `KEPT`, which the kit's own target holds whole.

use std::path::Path;
use std::process::ExitCode;

use atomos_testkit::full_place::{self, Row};
use atomos_testkit::namespaces::Test;

mod made;

fn main() -> ExitCode {
    full_place::run(ROWS, TESTS)
}

/// Verifies: REQ-FILE-13. Technique: scenario. Oracle: specification --
/// atomos-keyring started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_keyring_opens_its_device_vault_on_a_full_place",
    laid: device_vault_laid,
    served: device_vault_served,
}];

/// That the rows here are the table's for atomos-keyring.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-keyring, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-keyring", ROWS);
}

// The keyring's device vault: its start (`answer` in its `main`) opens it
// on its dataset (`device_vault::Kept::open`), read whole, each entry
// marked under /run -- here a directory beside --, and makes it only where
// it is not there, the first start's act. The vault that gives its key is
// opened by the TPM's seal on the ESP: here a vault made once for the run.

/// The entry laid.
const HOST_KEY: &str = "ssh_host_key";

/// What it holds.
const HOST_KEY_SECRET: &[u8] = b"made-while-the-place-had-room";

fn machine_vault() -> &'static atomos_vault::Vault {
    static VAULT: std::sync::OnceLock<atomos_vault::Vault> = std::sync::OnceLock::new();
    VAULT.get_or_init(|| {
        atomos_vault::Vault::create(
            &atomos_secret::SecretString::from("the image's passphrase"),
            atomos_cryptography::password::Cost::FLOOR,
        )
        .expect("a vault")
    })
}

/// The device vault's file, in its dataset below the state directory.
fn device_vault(place: &Path) -> std::path::PathBuf {
    place.join("vault").join(atomos_keyring::device_vault::FILE)
}

fn device_vault_laid(place: &Path) {
    use atomos_keyring::device_vault::{Kept, Place};
    std::fs::create_dir(place.join("vault")).expect("the device vault's dataset");
    let vault = machine_vault();
    let key = vault.device_vault_key().expect("the device vault's key");
    let mut kept = Kept::open(
        Place::File(device_vault(place)),
        key,
        vault,
        None,
        made::anchor_beside(&Place::File(device_vault(place))),
    )
    .expect("a device vault not there yet");
    assert!(kept.is_undecided());
    kept.make().expect("made, as its pool's record planned it");
    kept.keep(&[(HOST_KEY, &atomos_secret::Buffer::from(HOST_KEY_SECRET))])
        .expect("the host key kept");
}

fn device_vault_served(place: &Path) {
    use atomos_keyring::device_vault::{Kept, Place};
    let run = tempfile::tempdir().expect("a directory of the run's");
    let marks = run.path().join("kept");
    let vault = machine_vault();
    let key = vault.device_vault_key().expect("the device vault's key");
    let kept = Kept::open(
        Place::File(device_vault(place)),
        key,
        vault,
        Some(marks.clone()),
        made::anchor_beside(&Place::File(device_vault(place))),
    )
    .unwrap_or_else(|why| {
        panic!(
            "its device vault on a full place: {}",
            atomos_error::said(&why)
        )
    });
    assert_eq!(kept.place(), Some(&Place::File(device_vault(place))));
    let secret = kept
        .get(HOST_KEY)
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    assert!(
        secret.expose_secret() == HOST_KEY_SECRET,
        "another host key"
    );
    assert!(marks.join(HOST_KEY).is_file(), "the host key's mark");
}
