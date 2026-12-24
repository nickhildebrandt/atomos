// SPDX-License-Identifier: Apache-2.0

//! The accounts a file declares: their passwords, keys, groups and shells.

use atomos_config::expectations::{Check, Level};
use indoc::indoc;

use super::common::claims::{claims, claims_on};
use super::{COHERENT, HOME};

#[test]
fn an_account_is_claimed_to_have_no_usable_password() {
    // Section 20: key pairs only. The claim that matters is the negative one.
    let source = "users:\n  - name: nick\n    service: false\n";
    let expectations = claims(source);
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "users:no_password/nick")
        .expect("the no-password claim");
    // Locked, asked for positively of the shadow file's entry: an empty
    // password field is a way in too.
    assert_eq!(
        claim.check,
        Check::PasswordLocked {
            account: "nick".to_owned()
        }
    );
    // The account database's answer, and said as such: trying a password on
    // the running system would need a password to try.
    assert_eq!(claim.level, Level::Two);

    // What runs as the account is the kernel's answer.
    let runs = expectations
        .iter()
        .find(|expectation| expectation.id == "users:runs_as/nick")
        .expect("a process runs as it");
    assert_eq!(runs.level, Level::Three);
}

/// Verifies: REQ-PERM-295. Technique: equivalence partitioning -- a
/// person and a service account. Oracle: the coordinator's decision of
/// 2027-01-01 (attack-r60-2): a person's login starts with `0077`; a
/// service account's mask is not a person's to be given. Escape: ESC-88.
#[test]
fn a_person_s_login_is_claimed_to_start_with_the_person_s_mask() {
    let source = "users:\n  - name: nick\n    service: false\n  - name: keeper\n    service: \
                  true\n";
    let expectations = claims(source);
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "users:mask/nick")
        .expect("the person's mask is claimed");
    assert_eq!(claim.level, Level::Three);
    assert_eq!(
        claim.check,
        Check::CommandSucceeds {
            argv: [
                "runuser",
                "-l",
                "-s",
                "/bin/sh",
                "-c",
                "[ \"$(umask)\" = 0077 ]",
                "nick"
            ]
            .map(str::to_owned)
            .to_vec()
        }
    );
    assert!(
        expectations
            .iter()
            .all(|expectation| expectation.id != "users:mask/keeper")
    );
}

#[test]
fn a_declared_key_is_claimed_present_by_its_body_not_its_comment() {
    let expectations = claims_on(HOME, COHERENT);
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "ssh:key/nick/0")
        .expect("the key claim");
    let Check::FileContains { path, needle } = &claim.check else {
        panic!("expected a file check");
    };
    // Root's file for the account, never its home (`SSH_AUTHORISED_KEYS`).
    assert_eq!(path, "/etc/atomos/ssh/nick");
    assert_eq!(path, &atomos_config::expectations::authorised_keys("nick"));
    assert_eq!(needle, "AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse");
    assert!(!needle.contains("@ws"), "the comment is free text");
}

#[test]
fn group_membership_is_proven_against_the_running_system() {
    let source = "users:\n  - name: nick\n    service: false\n    groups: [sudo]\n";
    let expectations = claims(source);
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "users:group/nick/sudo")
        .expect("the group claim");
    assert!(
        claim.level >= Level::Three,
        "reading /etc/group is not proof"
    );
}

#[test]
fn a_declared_shell_is_claimed_against_the_line_it_was_written_on() {
    let source = indoc! {"
        users:
          - name: svc
            service: false
            shell: /usr/sbin/nologin
    "};
    let expectations = claims(source);
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "users:shell/svc")
        .expect("the shell claim");
    assert_eq!(claim.origin.field(), "users.shell");
    assert_eq!(claim.origin.line(), Some(4));
}

/// Verifies: REQ-PERM-181. Technique: partition. Oracle: specification.
#[test]
fn an_account_s_written_id_is_claimed_its_id_on_the_machine() {
    // Partition over a person and a service account with a written `uid`
    // (Q-125): each is claimed to be its id, as the kernel says it, from the
    // line that writes it, and broken by the account's line given another.
    let source = "users:\n  - name: ada\n    service: false\n    uid: 36399\n  - name: wiki\n    \
                  service: true\n    uid: 640\n";
    let expectations = claims(source);
    for (name, uid, line, other) in [("ada", "36399", 4, 36_398), ("wiki", "640", 7, 641)] {
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == format!("users:id/{name}"))
            .unwrap_or_else(|| panic!("{name}'s id is claimed"));
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{:?}", claim.check);
        };
        assert_eq!(
            argv[2],
            format!("test \"$(id -u '{name}'; echo .)\" = '{uid}\n.'"),
            "{name}"
        );
        assert_eq!(
            (claim.origin.field(), claim.origin.line(), claim.level),
            ("users.uid", Some(line), Level::Two)
        );
        let atomos_config::expectations::Breaker::Commands { breaks, .. } = &claim.breaker else {
            panic!("{:?}", claim.breaker);
        };
        assert!(
            breaks.contains(&format!("$1 == \"{name}\" {{ $3 = \"{other}\" }}")),
            "{breaks}"
        );
    }
}

/// Verifies: REQ-PERM-282. Technique: partition. Oracle: specification.
///
/// Every account the configuration declares is claimed refused the
/// machine's own disks by the kernel, as a process of the account with its
/// own groups opens them -- the rights that hold util-linux's fdisk, sfdisk
/// and wipefs (decision 0300, point 4 as amended 2026-12-28) -- and an
/// account the entry gives `disk` claims no refusal: a person, a service
/// account and a person given `disk`.
#[test]
fn every_account_not_given_the_disk_group_is_claimed_refused_the_machine_s_disks() {
    let source = "users:\n  - name: ada\n    service: false\n  - name: wiki\n    service: true\n  \
                  - name: archivist\n    service: false\n    groups: [disk]\n";
    let expectations = claims(source);
    let refused = |name: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == format!("users:disks_refused/{name}"))
    };
    assert!(refused("archivist").is_none(), "given `disk` on purpose");
    for (name, line) in [("ada", 2), ("wiki", 4)] {
        let claim = refused(name).unwrap_or_else(|| panic!("{name}'s disks are claimed refused"));
        assert_eq!(
            (claim.origin.field(), claim.origin.line(), claim.level),
            ("users.name", Some(line), Level::Three)
        );
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{:?}", claim.check);
        };
        let script = &argv[2];
        // The account's own ids and the groups its entry gives it, as a
        // log-in has them; each fixed disk and partition opened for reading
        // and for reading and writing; refused for want of the right alone;
        // and a machine whose disks were all missed fails.
        for said in [
            format!("gid=$(id -g {name}) || exit 1;"),
            // The refusal read in the C locale, whatever language the
            // machine speaks: the shell's message is glibc's, translated.
            format!("setpriv --reuid={name} --regid=\"$gid\" --init-groups env LC_ALL=C sh -c"),
            "root=$(mountpoint -d /)".to_owned(),
            "[ \"$(cat \"$block/removable\")\" = 0 ]".to_owned(),
            "refused 'exec 3< \"$0\"' \"/dev/${part##*/}\"".to_owned(),
            "refused 'exec 3<> \"$0\"' \"/dev/${part##*/}\"".to_owned(),
            "case $said in *'Permission denied'*) ;; *) return 1;; esac".to_owned(),
            "[ -n \"$found\" ]".to_owned(),
        ] {
            assert!(script.contains(&said), "{name}: {said} in {script}");
        }
        let atomos_config::expectations::Breaker::Commands { breaks, mends, .. } = &claim.breaker
        else {
            panic!("{:?}", claim.breaker);
        };
        assert!(
            breaks.contains(&format!(
                "$1 == \"disk\" {{ $4 = ($4 == \"\" ? \"{name}\" : $4 \",{name}\") }}"
            )),
            "{breaks}"
        );
        // The mend puts the account files kept before back, group among them.
        assert!(
            mends.contains("for file in passwd shadow group gshadow")
                && mends.contains("mv /run/atomos-broken-$file /etc/$file"),
            "{mends}"
        );
    }
}

/// Verifies: REQ-PERM-282. Technique: scenario. Oracle: specification.
///
/// The claim's script, run against a machine of files: a fixed disk with a
/// partition, a removable disk whose partition holds `/`, and a removable
/// optical drive. Every node of the fixed disk and of the disk beneath `/`
/// is opened as the account and must be refused; the drive, a person's own
/// medium, is not opened; a node the account can read fails the claim.
#[test]
fn the_disk_beneath_the_root_is_held_though_it_is_removable_and_another_removable_one_is_not() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let expectations = claims("users:\n  - name: ada\n    service: false\n");
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "users:disks_refused/ada")
        .expect("ada's disks are claimed refused");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-disks-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let sys = at.join("sys");
    // Each device under sys/devices, named in sys/block and by its number
    // in sys/dev/block, as the kernel lays them out.
    let device = |name: &str, number: &str, parent: Option<&str>, removable: &str| {
        let place = parent.map_or_else(
            || sys.join("devices").join(name),
            |disk| sys.join("devices").join(disk).join(name),
        );
        std::fs::create_dir_all(&place).expect("a device's directory");
        std::fs::write(place.join("dev"), format!("{number}\n")).expect("its number");
        if parent.is_some() {
            std::fs::write(place.join("partition"), "1\n").expect("a partition");
        } else {
            std::fs::write(place.join("removable"), format!("{removable}\n")).expect("removable");
            std::fs::create_dir_all(sys.join("block")).expect("sys/block");
            symlink(&place, sys.join("block").join(name)).expect("its sys/block name");
        }
        std::fs::create_dir_all(sys.join("dev/block")).expect("sys/dev/block");
        symlink(&place, sys.join("dev/block").join(number)).expect("its number's name");
        let node = at.join("dev").join(name);
        std::fs::create_dir_all(at.join("dev")).expect("dev");
        std::fs::write(&node, "").expect("its node");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the node it just wrote, root's and the disk group's alone"
        )]
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o000))
            .expect("root's and disk's alone");
    };
    device("vda", "254:0", None, "0");
    device("vda1", "254:1", Some("vda"), "");
    device("sdb", "8:16", None, "1");
    device("sdb1", "8:17", Some("sdb"), "");
    device("sr0", "11:0", None, "1");
    let programs = at.join("bin");
    std::fs::create_dir_all(&programs).expect("the stand-ins' directory");
    for (program, body) in [
        ("id", "echo 1000".to_owned()),
        ("mountpoint", "echo 8:17".to_owned()),
        // setpriv runs what follows its own options, as the account; here
        // as the test's own user, who may open none of the nodes.
        (
            "setpriv",
            format!(
                "echo \"$*\" >> '{}/asked'\nwhile [ \"$1\" != env ]; do shift; done\nexec \"$@\"",
                at.display()
            ),
        ),
    ] {
        atomos_testkit::executable::write(
            programs.join(program),
            format!("#!/bin/sh\n{body}\n"),
            0o755,
        );
    }
    let script = argv[2]
        .replace("/sys/", &format!("{}/", sys.display()))
        .replace("\"/dev/${part", &format!("\"{}/dev/${{part", at.display()));
    let held = || {
        atomos_testkit::run::command("sh")
            .args(["-c", &script])
            .env("PATH", format!("{}:/usr/bin:/bin", programs.display()))
            .status()
            .expect("sh runs")
            .success()
    };
    assert!(held(), "{script}");
    let asked = std::fs::read_to_string(at.join("asked")).expect("what was opened");
    for name in ["vda", "vda1", "sdb", "sdb1"] {
        for way in ["<", "<>"] {
            assert!(
                asked.contains(&format!(
                    "sh -c exec 3{way} \"$0\" {}/dev/{name}\n",
                    at.display()
                )),
                "{name} {way}: {asked}"
            );
        }
    }
    assert!(!asked.contains("/dev/sr0"), "{asked}");
    // A partition the account can read is a disk not held.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own node to the account"
    )]
    std::fs::set_permissions(at.join("dev/sdb1"), std::fs::Permissions::from_mode(0o644))
        .expect("readable");
    assert!(!held(), "a readable partition beneath / passed");
}
