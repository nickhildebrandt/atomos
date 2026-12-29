// SPDX-License-Identifier: Apache-2.0

//! The settings file from the outside.
//!
//! It exists before the installer does for one reason: a file written by hand —
//! which is how a machine built for its wiring gets its bindings — is a file
//! somebody needs to be able to check. So what is tested is the part with a person in
//! front of it: what it says about a machine, and what it says about a file that
//! would leave one unable to come up.

#[expect(
    dead_code,
    reason = "the project directory alone: this target runs nothing through `run`"
)]
mod common;

use std::path::{Path, PathBuf};

use common::Workspace;

fn written(at: &Path, contents: &str) -> PathBuf {
    let path = at.join("machine.settings.yaml");
    std::fs::write(&path, contents).expect("a settings file");
    path
}

fn check(path: &Path) -> (bool, String) {
    let produced = common::atomos()
        .args(["validate".as_ref(), "--settings".as_ref(), path.as_os_str()])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut said = String::from_utf8_lossy(&produced.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&produced.stderr));
    (produced.status.success(), said)
}

const GATEWAY: &str = "hostname: gw01\nnetworks:\n  \
     - network: wan\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n  \
     - network: private\n    socket: a4:bb:6d:00:1f:02\n    tagged: false\n  \
     - network: guests\n    socket: a4:bb:6d:00:1f:02\n    tagged: true\n\
     pools:\n  - pool: data\n    disks: [SERIAL1, SERIAL2]\n\
     layout: 0e5c1d2b\n";

#[test]
fn it_says_what_the_file_means_rather_than_what_it_says() {
    // Somebody checking a file they wrote wants to know what it *means*; the
    // file itself is right there to read.
    let at = Workspace::new("settings-meaning");
    let (ok, said) = check(&written(&at, GATEWAY));
    assert!(ok, "{said}");

    assert!(said.contains("\u{2502} Hostname  gw01"), "{said}");
    // The one line that is worth the whole command: a tagged network says which
    // socket's name it sits on, which is what a VLAN's parent is -- the
    // port of the untagged network, which is a link above it that hears no
    // VLAN of the socket (measurement 0487), or a session dialled over it.
    assert!(said.contains("tagged, on top of private_port"), "{said}");
    assert!(
        said.contains("untagged beside VLANs, on the socket named private_port"),
        "{said}"
    );
    assert!(
        said.contains("untagged, and the socket answers to this name"),
        "a socket of no VLAN is its network: {said}"
    );
    assert!(said.contains("2 disk(s), created here"), "{said}");
    assert!(said.contains("\u{2502} Layout    0e5c1d2b"), "{said}");
}

#[test]
fn a_machine_with_nothing_bound_yet_says_so_in_words() {
    let at = Workspace::new("settings-bare");
    let (ok, said) = check(&written(&at, "hostname: box\n"));
    assert!(ok, "{said}");
    assert!(said.contains("none bound yet"), "{said}");
    assert!(said.contains("no pool bound yet"), "{said}");
    assert!(said.contains("none recorded"), "{said}");
}

#[test]
fn a_file_that_would_leave_a_machine_unable_to_come_up_is_refused() {
    let at = Workspace::new("settings-refused");
    for (contents, expected) in [
        ("hostname: GW\n", "hostname"),
        (
            "hostname: gw\nnetworks:\n  \
             - network: a\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n  \
             - network: b\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n",
            "both untagged",
        ),
        (
            "hostname: gw\npools:\n  \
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
    let at = Workspace::new("settings-absent");
    let (ok, said) = check(&at.join("nothing.yaml"));
    assert!(!ok, "{said}");
    assert!(said.contains("nothing.yaml"), "{said}");
}

/// Whether the image refused the name itself, rather than something else the
/// snippet leaves out: a network with no `dns` block is a contradiction of its
/// own, and not one this is asking about.
fn refuses_the_name(
    parsed: &Result<atomos_config::schema::Config, atomos_config::error::Error>,
    field: &str,
) -> bool {
    matches!(parsed, Err(atomos_config::error::Error::Invalid(invalid)) if invalid.field == field)
}

/// The machine `t` of the project `project`, its file `machine`, assembled
/// as a build assembles it.
fn assembled_from_text(
    project: &str,
    machine: &str,
) -> Result<atomos_config::schema::Config, atomos_config::error::Error> {
    use atomos_config::project;
    let read = project::read(project::FILE, project)?;
    let own = project::image("t.atomos.yaml", machine)?;
    let entry = &read.machines[0];
    Ok(project::assemble_every(
        &read,
        project::FILE,
        vec![(entry, "t.atomos.yaml".to_owned(), own)],
    )?
    .remove(0)
    .2)
}

#[test]
fn the_names_settings_take_are_the_names_an_image_gives() {
    // The settings crate depends on no crate of the configuration's, so it
    // holds the image's naming rule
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
        long(63),
        long(64),
        String::new(),
        "Wan".to_owned(),
        "1wan".to_owned(),
        "_wan".to_owned(),
        "wan-1".to_owned(),
        "wan-".to_owned(),
        "wan.1".to_owned(),
        "wan 1".to_owned(),
        "w\u{e4}n".to_owned(),
    ];
    for name in &names {
        let image = assembled_from_text(
            &format!(
                "name: t\ndomain: home.arpa\nnetworks:\n  - name: {name:?}\n    \
                 range: 192.168.10.0/24\n    vlan: 140\nmachines:\n  - name: t\n    \
                 instances: one\n"
            ),
            &format!(
                "vault:\n  unlock: passphrase\nnetworks:\n  - network: {name:?}\n    \
                 role: provider\n"
            ),
        );
        let settings = atomos_settings::Settings::read(&format!(
            "hostname: box\nnetworks:\n  - network: {name:?}\n    socket: \
             a4:bb:6d:00:1f:01\n    tagged: false\n"
        ));
        assert_eq!(
            refuses_the_name(&image, "networks.name"),
            settings.is_err(),
            "the network {name:?}: the image says {image:?}, the settings {settings:?}"
        );

        let image = atomos_config::recommended::alone(
            "t.atomos.yaml",
            "t",
            &format!(
                "pools:\n  - name: {name:?}\n    disks: 2\n    \
                 datasets:\n      - name: srv\n        path: /srv\n"
            ),
        );
        let settings = atomos_settings::Settings::read(&format!(
            "hostname: box\npools:\n  - pool: {name:?}\n    disks: [S1]\n\
             "
        ));
        assert_eq!(
            refuses_the_name(&image, "pools.name"),
            settings.is_err(),
            "the pool {name:?}: the image says {image:?}, the settings {settings:?}"
        );
    }
}

#[test]
fn the_host_names_settings_take_are_the_names_a_machine_is_given() {
    // Equivalence of two rules, over the partitions of a name -- a letter
    // first or a digit, the case, the characters, a hyphen at either end, a
    // dot, the empty name and the label's sixty-three characters either side.
    // The oracle is the image's own rule: a machine's settings name the
    // machine the image was built for, and the image refuses one its
    // configuration names otherwise (`atomos_config::schema::Config::bind`),
    // so a host name the settings take is one a single machine of a project
    // may have, and one they refuse, one none may.
    let names = [
        "gw01".to_owned(),
        "a".to_owned(),
        "gw-01".to_owned(),
        "n".repeat(63),
        "n".repeat(64),
        String::new(),
        "1gw".to_owned(),
        "-gw".to_owned(),
        "gw-".to_owned(),
        "GW01".to_owned(),
        "gw_01".to_owned(),
        "gw01.office".to_owned(),
        "g\u{e4}".to_owned(),
    ];
    for name in &names {
        let image = atomos_config::project::read(
            atomos_config::project::FILE,
            &format!(
                "name: t\nsites:\n  - name: lab\n    timezone: UTC\n    people: 1\nmachines:\n  \
                 - name: {name:?}\n    instances: one\n"
            ),
        );
        let settings = atomos_settings::Settings::read(&format!("hostname: {name:?}\n"));
        let refused = matches!(
            &image,
            Err(atomos_config::error::Error::Invalid(invalid)) if invalid.field == "machines.name"
        );
        assert_eq!(
            refused,
            settings.is_err(),
            "the machine {name:?}: the image says {image:?}, the settings {settings:?}"
        );
        assert_eq!(image.is_ok(), settings.is_ok(), "{name:?}");
    }
}

/// The settings the installed fixture's QEMU tests install `box` with
/// (`tests/qemu/installed.rs`), read as `validate` reads a person's: what
/// they say of the machine is what the file says.
#[test]
fn the_installed_fixture_s_settings_say_their_machine() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/machines/installed/settings.yaml");
    let (ok, said) = check(&path);
    assert!(ok, "{said}");
    assert!(said.contains("\u{2502} Hostname  box"), "{said}");
    assert!(
        said.contains("untagged, and the socket answers to this name"),
        "{said}"
    );
    assert!(said.contains("1 disk(s), created here"), "{said}");
}
