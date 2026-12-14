// SPDX-License-Identifier: Apache-2.0

//! The claims every file makes, and the system block's: the hostname, the
//! fully qualified name, sleep, the locale and the virtual machine's
//! console.

use std::collections::BTreeSet;

use atomos_config::expectations::{Check, Level, derive};
use indoc::indoc;

use super::config;

#[test]
fn a_minimal_file_still_makes_claims() {
    // Defaults are claims too. A file that declares no timezone still promises
    // the system is on UTC, and that promise is checkable.
    let expectations = derive(&config("name: minimal\n"));
    let ids: BTreeSet<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    for expected in [
        "system:hostname/file",
        "system:hostname/live",
        "system:timezone/link",
        "system:timezone/live",
        "system:keyboard/file",
        "system:locale/file",
        "identity:image_id",
    ] {
        assert!(ids.contains(expected), "missing {expected} from {ids:?}");
    }
}

#[test]
fn every_machine_is_asked_that_no_boot_compiled_its_keymap() {
    // M15.31: the console is set from the build's caches, and a cache a boot
    // wrote is younger than the image's time stamps, which are all 0. The
    // claim is made of a layout nobody wrote down as well: every image has a
    // console.
    for source in ["name: minimal\n", "name: gw\nsystem:\n  keyboard: de\n"] {
        let expectations = derive(&config(source));
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == "system:keyboard/compiled_once")
            .expect("the claim that no boot compiles the keymap");
        assert_eq!(claim.level, Level::Three);
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("a yes or no: {:?}", claim.check);
        };
        let script = argv.last().expect("a script");
        assert!(
            script.starts_with("test -e /etc/console-setup/cached_setup_keyboard.sh && "),
            "a cache that is not there is no cache left alone: {script}"
        );
        assert!(
            script.contains("-name 'cached_*' -newermt @0"),
            "every cache, younger than the image: {script}"
        );
    }
}

#[test]
fn a_machine_that_never_sleeps_is_asked_so_and_one_that_may_is_not() {
    let ids = |source: &str| -> BTreeSet<String> {
        derive(&config(source))
            .into_iter()
            .map(|expectation| expectation.id)
            .filter(|id| id.starts_with("system:sleep/"))
            .collect()
    };
    assert!(ids("name: minimal\n").is_empty());
    assert!(ids("name: minimal\nsystem:\n  sleep: allowed\n").is_empty());
    assert_eq!(
        ids("name: minimal\nsystem:\n  sleep: never\n"),
        [
            "system:sleep/lid",
            "system:sleep/lid-file",
            "system:sleep/never-file",
            "system:sleep/refused"
        ]
        .map(str::to_owned)
        .into()
    );
    // Said of the line the field is on.
    let never = derive(&config("name: minimal\nsystem:\n  sleep: never\n"));
    let lid = never
        .iter()
        .find(|expectation| expectation.id == "system:sleep/lid")
        .expect("the claim");
    assert_eq!(
        (lid.origin.field.as_str(), lid.origin.line),
        ("system.sleep", Some(3))
    );
}

#[test]
fn the_hostname_defaults_to_the_build_name() {
    let expectations = derive(&config("name: minimal\n"));
    let hostname = expectations
        .iter()
        .find(|expectation| expectation.id == "system:hostname/file")
        .expect("hostname claim");
    assert_eq!(
        hostname.check,
        Check::FileEquals {
            path: "/etc/hostname".to_owned(),
            content: "minimal".to_owned()
        }
    );
    // Not written as a host name, and so said of the line its name is
    // written on: the name is what it is.
    assert_eq!(hostname.origin.field, "name");
    assert_eq!(hostname.origin.line, Some(1));
}

#[test]
fn a_declared_value_carries_the_line_it_was_written_on() {
    let source = indoc! {"
        name: gw
        system:
          hostname: gw01
    "};
    let expectations = derive(&config(source));
    let hostname = expectations
        .iter()
        .find(|expectation| expectation.id == "system:hostname/live")
        .expect("hostname claim");
    assert_eq!(
        hostname.origin.line,
        Some(3),
        "a failure must be able to point at the declaration"
    );
    assert_eq!(hostname.origin.field, "system.hostname");
}

#[test]
fn every_setting_is_proven_against_the_running_system_not_only_the_file() {
    // Level 1 is never proof on its own (§7). Each setting must have a claim
    // that asks the system, not only one that reads back a file.
    //
    // The keyboard was the one exception for a while, because nothing in the
    // image applied a console keymap and a permanently red claim is how a
    // check teaches people to ignore checks. It is not an exception any more:
    // console-setup applies it and the claim asks the console what it is
    // holding (Q-045).
    let expectations = derive(&config("name: minimal\n"));
    for area in ["hostname", "timezone", "keyboard", "locale"] {
        let has_live = expectations.iter().any(|expectation| {
            expectation.id.starts_with(&format!("system:{area}"))
                && expectation.level >= Level::Three
        });
        assert!(has_live, "{area} is only checked at level 1");
    }
}

#[test]
fn negative_claims_are_derived_too() {
    // Claims that fail on a machine where something is there that should
    // not be: root reachable by a password, the image's own filesystem
    // blocked, a policy that forbids starting a service (M15.30).
    let expectations = derive(&config("name: minimal\n"));
    for id in [
        "system:root/no_password",
        "hardening:blocked/not_squashfs",
        "system:services/no_start_policy",
    ] {
        assert!(
            expectations.iter().any(|expectation| expectation.id == id),
            "{id}: nothing is checked from the side that should fail"
        );
    }
}

#[test]
fn derivation_is_deterministic() {
    // §13: the same configuration yields a byte-identical expectation set. Two
    // separate parses, because a stray pointer or hash order would show here.
    let source = indoc! {"
        name: gw
        description: a gateway
        system:
          hostname: gw01
          timezone: Europe/Berlin
          keyboard: de
          locale: de_DE.UTF-8
    "};
    let first = derive(&config(source));
    let second = derive(&config(source));
    assert_eq!(first, second);
    assert_eq!(
        format!("{first:?}"),
        format!("{second:?}"),
        "the rendered form must match too, since it is what gets embedded"
    );
}

#[test]
fn identifiers_are_unique() {
    // Two claims sharing an identifier means one of them cannot be reported or
    // skipped by name.
    let source = indoc! {"
        name: gw
        description: a gateway
        system:
          hostname: gw01
          timezone: Europe/Berlin
          keyboard: de
          locale: de_DE.UTF-8
    "};
    let expectations = derive(&config(source));
    let unique: BTreeSet<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    assert_eq!(unique.len(), expectations.len(), "duplicate expectation id");
}

#[test]
fn a_description_is_claimed_when_present_and_not_when_absent() {
    let with = derive(&config("name: gw\ndescription: a gateway\n"));
    assert!(
        with.iter()
            .any(|expectation| expectation.id == "identity:pretty_name")
    );

    let without = derive(&config("name: gw\n"));
    assert!(
        !without
            .iter()
            .any(|expectation| expectation.id == "identity:pretty_name")
    );
}

#[test]
fn the_domain_is_claimed_to_be_the_machines_own_name() {
    // One claim, the whole name: the machine's own name under the domain,
    // which says the domain was adopted and says it of this machine.
    let expectations = derive(&config("name: gw\ndomain: office.example.com\n"));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "system:fqdn")
        .expect("the domain claim");
    assert_eq!(claim.level, Level::Three, "asking a file is not enough");
    assert_eq!(claim.origin.field, "domain");
    assert!(
        matches!(&claim.check, Check::CommandSucceeds { argv } if argv.last().is_some_and(|script| script.contains("'gw.office.example.com'"))),
        "{:?}",
        claim.check
    );
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "domain:resolves"),
        "and not a second claim that asks the same and looks for less"
    );
}

#[test]
fn a_domain_makes_the_fully_qualified_name_a_claim_of_its_own() {
    // Separate from the hostname on purpose: `hostname` reads a file and
    // `hostname -f` resolves, so this is the one that fails when /etc/hosts is
    // wrong -- which is the failure nobody notices until something else breaks.
    let source = indoc! {"
        name: gw
        domain: office.example.com
        system:
          hostname: gw01
    "};
    let fqdn = derive(&config(source))
        .into_iter()
        .find(|expectation| expectation.id == "system:fqdn")
        .expect("fqdn claim");
    // The whole name, compared whole: a part of it is in longer names.
    assert_eq!(
        fqdn.check,
        Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "test \"$(hostname -f)\" = 'gw01.office.example.com'".to_owned(),
            ],
        }
    );
    assert!(fqdn.level >= Level::Three, "asking the file would not do");
}

#[test]
fn without_a_domain_there_is_no_fully_qualified_name_to_claim() {
    let ids: BTreeSet<String> = derive(&config("name: gw\n"))
        .into_iter()
        .map(|expectation| expectation.id)
        .collect();
    assert!(!ids.contains("system:fqdn"), "invented a domain");
}

#[test]
fn the_fully_qualified_name_uses_the_build_name_when_no_hostname_is_declared() {
    let source = indoc! {"
        name: gw
        domain: office.example.com
    "};
    let fqdn = derive(&config(source))
        .into_iter()
        .find(|expectation| expectation.id == "system:fqdn")
        .expect("fqdn claim");
    let Check::CommandSucceeds { argv } = &fqdn.check else {
        panic!("a yes or no: {:?}", fqdn.check);
    };
    assert!(
        argv.last()
            .is_some_and(|script| script.ends_with("= 'gw.office.example.com'")),
        "{argv:?}"
    );
}

/// Whether `check`, a claim of a pool's partition, holds where the kernel
/// has the block devices `devices` -- each its name in the kernel's, what
/// kind it is, its own name and its size in sectors -- as sysfs describes
/// them, under a directory of the call's own.
fn holds_on(check: &Check, devices: &[(&str, &str, &str, u64)]) -> bool {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-partition-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path().join("block");
    for (device, kind, name, size) in devices {
        let place = at.join(device);
        std::fs::create_dir_all(&place).expect("its place");
        std::fs::write(
            place.join("uevent"),
            format!("DEVNAME={device}\nDEVTYPE={kind}\nPARTNAME={name}\n"),
        )
        .expect("written");
        std::fs::write(place.join("size"), format!("{size}\n")).expect("written");
    }
    let Check::CommandSucceeds { argv } = check else {
        panic!("a yes or no: {check:?}");
    };
    let script = argv[2].replace("/sys/class/block", &at.display().to_string());
    assert_ne!(script, argv[2], "the claim reads every block device");
    std::process::Command::new(&argv[0])
        .args([&argv[1], &script])
        .status()
        .expect("sh runs")
        .success()
}

/// That `check`, the claim of the partition of an 8 GiB pool `data`, holds
/// on the partition the build named its first member, on whichever disk it
/// is, at its size -- and on nothing else.
fn found_wherever_it_is(check: &Check) {
    let sectors = 8_u64 * 1024 * 1024 * 1024 / 512;
    let part = |device, name, size| (device, "partition", name, size);
    let slots = [
        ("vda", "disk", "", 10_000_000),
        part("vda1", "EFI System", 1_048_576),
        part("vda2", "atomos_20261214T0900Z", 4_194_304),
        part("vda3", "atomos_20261214T0900Z_verity", 524_288),
        part("vda4", "_empty", 4_194_304),
        part("vda5", "_empty", 524_288),
    ];
    let disk = |member: (&'static str, &'static str, &'static str, u64)| {
        let mut disk = slots.to_vec();
        disk.push(member);
        disk
    };
    assert!(holds_on(check, &disk(part("vda6", "data:1", sectors))));
    // Wherever it is: the second, as the layout before the slots had it; on
    // a disk of its own; on a SCSI disk.
    assert!(holds_on(
        check,
        &[slots[1], part("vda2", "data:1", sectors)]
    ));
    for (device, member) in [("vdb", "vdb1"), ("sda", "sda1")] {
        let mut devices = slots.to_vec();
        devices.push((device, "disk", "", sectors + 4096));
        devices.push(part(member, "data:1", sectors));
        assert!(holds_on(check, &devices), "{member}");
    }
    // Another size, another pool's, a name that only starts with its, a
    // device of that name that is no partition, or no member at all, fails.
    assert!(!holds_on(check, &disk(part("vda6", "data:1", sectors / 2))));
    assert!(!holds_on(check, &disk(part("vda6", "more:1", sectors))));
    assert!(!holds_on(check, &disk(part("vda6", "data:10", sectors))));
    assert!(!holds_on(check, &disk(("dm-0", "disk", "data:1", sectors))));
    assert!(!holds_on(check, &slots));
}

#[test]
fn a_virtual_machine_claims_its_console_and_its_disk() {
    let claims = derive(&config(indoc! {"
        name: runner
        target: vm
        storage:
          pools:
            - name: data
              disks: 1
              mirrored: false
              subvolumes: [{ name: work, path: /srv/work }]
        vm:
          pools:
            - pool: data
              size: 8GiB
    "}));
    let find = |id: &str| {
        claims
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id} is missing"))
    };

    assert!(matches!(
        &find("output:built/qcow2").check,
        Check::ArtefactExists { kind } if kind == "qcow2"
    ));
    let Check::FileContains { path, needle } = &find("target:vm/serial_console").check else {
        panic!("a file claim");
    };
    assert_eq!(
        (path.as_str(), needle.as_str()),
        ("/proc/cmdline", "console=ttyS0")
    );

    // The pool's partition is the one the build named its first member,
    // wherever the table puts it -- after the ESP and the two slots, vda6,
    // today -- at the size the image gave it, in the kernel's 512-byte
    // sectors; and the claim points at the line the size was written on.
    let partition = find("target:vm/partition/data");
    assert_eq!(partition.origin.field, "vm.pools.size");
    assert_eq!(partition.origin.line, Some(12));
    found_wherever_it_is(&partition.check);

    // And it claims no firmware blobs, which a virtual machine is built without
    // (Q-068) -- the booted machine is what found this claim being made of it.
    assert!(
        !claims
            .iter()
            .any(|expectation| expectation.id == "base:firmware")
    );
    assert!(
        claims
            .iter()
            .any(|expectation| expectation.id == "base:microcode/intel")
    );
    let real = derive(&config("name: gw\n"));
    assert!(
        real.iter()
            .any(|expectation| expectation.id == "base:firmware")
    );

    // A stateless one has no partitions to claim.
    let stateless = derive(&config("name: runner\ntarget: vm\n"));
    assert!(
        !stateless
            .iter()
            .any(|expectation| expectation.id.starts_with("target:vm/partition/"))
    );
}

#[test]
fn a_locale_is_claimed_compiled_under_the_c_library_s_spelling() {
    // A modifier after the codeset, as the archive lists it: locale-gen
    // compiled sr_RS.UTF-8@latin into the build machine's own as
    // sr_RS.utf8@latin.
    for (written, listed) in [
        ("de_DE.UTF-8", "de_DE.utf8"),
        ("C.UTF-8", "C.utf8"),
        ("sr_RS.UTF-8@latin", "sr_RS.utf8@latin"),
    ] {
        let source = format!("name: gw\nsystem:\n  locale: {written}\n");
        let compiled = derive(&config(&source))
            .into_iter()
            .find(|expectation| expectation.id == "system:locale/compiled")
            .expect("claimed");
        assert_eq!(
            compiled.check,
            Check::CommandOutputContains {
                argv: vec!["locale".to_owned(), "-a".to_owned()],
                needle: listed.to_owned(),
            }
        );
    }
}
