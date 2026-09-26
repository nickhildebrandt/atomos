// SPDX-License-Identifier: Apache-2.0

//! The settings file from the outside.
//!
//! It exists before the installer does for one reason: a file written by hand —
//! which is how a PXE-booted machine gets its bindings — is a file somebody
//! needs to be able to check. So what is tested is the part with a person in
//! front of it: what it says about a machine, and what it says about a file that
//! would leave one unable to come up.

use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace(name: &str) -> PathBuf {
    let at = std::env::temp_dir().join(format!("atomos-settings-cli-{name}"));
    let _ = std::fs::remove_dir_all(&at);
    std::fs::create_dir_all(&at).expect("a writable temporary directory");
    at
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

    assert!(said.contains("hostname:     gw01"), "{said}");
    assert!(said.contains("the TPM"), "{said}");
    // The one line that is worth the whole command: a tagged network says which
    // socket's name it sits on, which is what a VLAN's parent is.
    assert!(said.contains("tagged, on top of private"), "{said}");
    assert!(
        said.contains("untagged, and the socket answers to this name"),
        "{said}"
    );
    assert!(said.contains("2 disk(s), created here"), "{said}");
    assert!(said.contains("layout:       0e5c1d2b"), "{said}");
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
