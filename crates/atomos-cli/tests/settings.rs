// SPDX-License-Identifier: Apache-2.0

//! The settings file from the outside.
//!
//! It exists before the installer does for one reason: a file written by hand —
//! which is how a PXE-booted machine gets its bindings — is a file somebody
//! needs to be able to check. So what is tested is the part with a person in
//! front of it: what it says about a machine, and what it says about a file that
//! would leave one unable to come up.

mod common;

use common::Workspace;
use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace(name: &str) -> Workspace {
    Workspace::new(&format!("settings-{name}"))
}

fn written(at: &Path, contents: &str) -> PathBuf {
    let path = at.join("machine.settings.yaml");
    std::fs::write(&path, contents).expect("a settings file");
    path
}

fn check(path: &Path) -> (bool, String) {
    let produced = Command::new(env!("CARGO_BIN_EXE_atomos"))
        .args(["settings", "check"])
        .arg(path)
        .output()
        .expect("the binary this test was built beside");
    let mut said = String::from_utf8_lossy(&produced.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&produced.stderr));
    (produced.status.success(), said)
}

const GATEWAY: &str = "settings: 1\nhostname: gw01\nnetworks:\n  \
     - name: wan\n    port: a4:bb:6d:00:1f:01\n    tagged: false\n  \
     - name: private\n    port: a4:bb:6d:00:1f:02\n    tagged: false\n  \
     - name: guests\n    port: a4:bb:6d:00:1f:02\n    tagged: true\n\
     storage:\n  - pool: data\n    disks: [SERIAL1, SERIAL2]\n\
     vault:\n  unlock: tpm\nlayout: 0e5c1d2b\n";

#[test]
fn it_says_what_the_file_means_rather_than_what_it_says() {
    // Somebody checking a file they wrote wants to know what it *means*; the
    // file itself is right there to read.
    let at = workspace("meaning");
    let (ok, said) = check(&written(&at, GATEWAY));
    assert!(ok, "{said}");

    assert!(said.contains("\u{2502} Hostname  gw01"), "{said}");
    assert!(said.contains("the TPM"), "{said}");
    // The one line that is worth the whole command: a tagged network says which
    // socket's name it sits on, which is what a VLAN's parent is.
    assert!(said.contains("tagged, on top of private"), "{said}");
    assert!(
        said.contains("untagged, and the socket answers to this name"),
        "{said}"
    );
    assert!(said.contains("2 disk(s), created here"), "{said}");
    assert!(said.contains("\u{2502} Layout    0e5c1d2b"), "{said}");
}

#[test]
fn a_machine_with_nothing_bound_yet_says_so_in_words() {
    let at = workspace("bare");
    let (ok, said) = check(&written(
        &at,
        "settings: 1\nhostname: box\nvault:\n  unlock: passphrase\n",
    ));
    assert!(ok, "{said}");
    assert!(said.contains("none bound yet"), "{said}");
    assert!(said.contains("no pool bound yet"), "{said}");
    assert!(said.contains("none recorded"), "{said}");
    assert!(said.contains("a passphrase on the console"), "{said}");
}

#[test]
fn a_file_that_would_leave_a_machine_unable_to_come_up_is_refused() {
    let at = workspace("refused");
    for (contents, expected) in [
        (
            "settings: 1\nhostname: GW\nvault:\n  unlock: tpm\n",
            "hostname",
        ),
        (
            "settings: 2\nhostname: gw\nvault:\n  unlock: tpm\n",
            "later atomos",
        ),
        (
            "settings: 1\nhostname: gw\nvault:\n  unlock: tpm\nnetworks:\n  \
             - name: a\n    port: a4:bb:6d:00:1f:01\n    tagged: false\n  \
             - name: b\n    port: a4:bb:6d:00:1f:01\n    tagged: false\n",
            "both untagged",
        ),
        (
            "settings: 1\nhostname: gw\nvault:\n  unlock: tpm\nstorage:\n  \
             - pool: one\n    disks: [S1]\n  - pool: two\n    disks: [S1]\n",
            "one pool",
        ),
    ] {
        let (ok, said) = check(&written(&at, contents));
        assert!(!ok, "that file should be refused: {said}");
        assert!(said.contains(expected), "{said}");
    }
}

#[test]
fn a_file_that_is_not_there_says_which_one() {
    let at = workspace("absent");
    let (ok, said) = check(&at.join("nothing.yaml"));
    assert!(!ok, "{said}");
    assert!(said.contains("nothing.yaml"), "{said}");
}

/// Whether the image refused the name itself, rather than something else the
/// snippet leaves out: a network with no `dns` block is a contradiction of its
/// own, and not one this is asking about.
fn refuses_the_name(
    parsed: &Result<atomos_config::Config, atomos_config::ConfigError>,
    field: &str,
) -> bool {
    matches!(parsed, Err(atomos_config::ConfigError::Invalid(invalid)) if invalid.field == field)
}

#[test]
fn the_names_settings_take_are_the_names_an_image_gives() {
    // The settings crate depends on nothing, so it holds the image's naming rule
    // in a copy of its own. A copy that drifted would accept a binding to a
    // name no image can have, or refuse one an image does; this is where both
    // crates are in reach to be asked the same question.
    let long = |n: usize| "n".repeat(n);
    let names = [
        "wan".to_owned(),
        "guest_2".to_owned(),
        "a".to_owned(),
        long(15),
        long(16),
        long(32),
        long(33),
        String::new(),
        "Wan".to_owned(),
        "1wan".to_owned(),
        "_wan".to_owned(),
        "wan-1".to_owned(),
        "wan.1".to_owned(),
        "wan 1".to_owned(),
        "w\u{e4}n".to_owned(),
    ];
    for name in &names {
        let image = atomos_config::parse(
            "image.yaml",
            &format!(
                "schema: 2\nname: t\nnetworks:\n  - name: {name:?}\n    role: provider\n    \
                 vlan: 140\n    address: 192.168.10.1/24\n"
            ),
        );
        let settings = atomos_settings::Settings::read(&format!(
            "settings: 1\nhostname: box\nnetworks:\n  - name: {name:?}\n    port: \
             a4:bb:6d:00:1f:01\n    tagged: false\nvault:\n  unlock: tpm\n"
        ));
        assert_eq!(
            refuses_the_name(&image, "networks.name"),
            settings.is_err(),
            "the network {name:?}: the image says {image:?}, the settings {settings:?}"
        );

        let image = atomos_config::parse(
            "image.yaml",
            &format!(
                "schema: 2\nname: t\nstorage:\n  pools:\n    - name: {name:?}\n      disks: 2\n      \
                 subvolumes:\n        - name: srv\n          mount: /srv\n"
            ),
        );
        let settings = atomos_settings::Settings::read(&format!(
            "settings: 1\nhostname: box\nstorage:\n  - pool: {name:?}\n    disks: [S1]\n\
             vault:\n  unlock: tpm\n"
        ));
        assert_eq!(
            refuses_the_name(&image, "storage.pools.name"),
            settings.is_err(),
            "the pool {name:?}: the image says {image:?}, the settings {settings:?}"
        );
    }
}
