// SPDX-License-Identifier: Apache-2.0

//! The claims every file makes, and the system block's: the hostname, the
//! fully qualified name, sleep, the locale and the virtual machine's
//! console.

use std::collections::BTreeSet;

use atomos_config::expectations::{Breaker, Check, Level, derive};
use atomos_test_world::answer::Outcome;
use indoc::indoc;

use super::common::claims::{claims, claims_on};
use super::common::projects::machine;

/// The claims of the machine `gw01` of a project whose file writes `blocks`
/// first, its file empty.
fn of_gw01(blocks: &str) -> Vec<atomos_config::expectations::Expectation> {
    derive(
        &machine(
            &format!("{blocks}name: office\nmachines:\n  - name: gw01\n    instances: one\n"),
            "gw01",
            "",
        )
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error))),
    )
}

#[test]
fn a_minimal_file_still_makes_claims() {
    // Defaults are claims too. A file that declares no timezone still promises
    // the system is on UTC, and that promise is checkable.
    let expectations = claims("");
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
        "identity:named",
        "identity:hostnamectl",
        "identity:os_release",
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
    for source in ["", "keyboard: de\n"] {
        let expectations = claims(source);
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
        claims(source)
            .into_iter()
            .map(|expectation| expectation.id)
            .filter(|id| id.starts_with("system:sleep/"))
            .collect()
    };
    assert!(ids("").is_empty());
    assert!(ids("sleep: allowed\n").is_empty());
    assert_eq!(
        ids("sleep: never\n"),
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
    let never = claims("sleep: never\n");
    let lid = never
        .iter()
        .find(|expectation| expectation.id == "system:sleep/lid")
        .expect("the claim");
    assert_eq!((lid.origin.field(), lid.origin.line()), ("sleep", Some(1)));
}

#[test]
fn the_hostname_defaults_to_the_build_name() {
    let expectations = claims("");
    let hostname = expectations
        .iter()
        .find(|expectation| expectation.id == "system:hostname/file")
        .expect("hostname claim");
    assert_eq!(
        hostname.check,
        Check::FileEquals {
            path: "/etc/hostname".to_owned(),
            content: "gw".to_owned()
        }
    );
    // Said of the line its entry in the project file names it on: the name
    // is what it is.
    assert_eq!(
        (
            hostname.origin.file(),
            hostname.origin.field(),
            hostname.origin.line()
        ),
        ("atomos.project.yaml: ".to_owned(), "machines.name", Some(7))
    );
}

#[test]
fn the_host_name_is_claimed_at_the_line_of_the_project_file_that_names_the_machine() {
    let expectations = of_gw01("domain: office.example.com\n");
    let hostname = expectations
        .iter()
        .find(|expectation| expectation.id == "system:hostname/live")
        .expect("hostname claim");
    assert_eq!(
        (
            hostname.origin.file(),
            hostname.origin.field(),
            hostname.origin.line()
        ),
        ("atomos.project.yaml: ".to_owned(), "machines.name", Some(4)),
        "a failure must be able to point at the declaration"
    );
    assert_eq!(
        hostname.check,
        Check::CommandSucceeds {
            argv: ["sh", "-c", "test \"$(hostname)\" = 'gw01'"]
                .map(str::to_owned)
                .to_vec()
        }
    );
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
    let expectations = claims("");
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
    let expectations = claims("");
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

/// The `MESSAGE_ID` of atomos's message `entries-left-out`, which atomos's
/// catalogue explains.
const ENTRIES_LEFT_OUT: &str = "fdace22a75b84508b6bb5001fb225e10";

/// Verifies: REQ-BUILD-715. Technique: partition. Oracle: specification.
#[test]
fn every_image_claims_its_caches_were_made_in_the_build_and_none_remade_at_its_start() {
    // Roadmap M15.102: the units the build's stamps keep from running, each
    // asked by name whether its condition was weighed and found false; the
    // loader, journalctl and systemd-sysusers asked what they find. Each
    // with a breaker that undoes what it holds.
    let expectations = claims("");
    let by_id = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id}: not claimed"))
    };
    let script = |id: &str| match &by_id(id).check {
        Check::CommandSucceeds { argv } => {
            assert_eq!(argv[..2], ["sh", "-c"], "{id}");
            argv[2].clone()
        }
        other => panic!("{id}: {other:?}"),
    };
    let not_run = script("system:caches/not_remade_at_start");
    for (unit, _) in atomos_config::expectations::UPDATED_IN_THE_BUILD {
        assert!(not_run.contains(&format!(" {unit}")), "{unit}: {not_run}");
    }
    // Run against a systemd that answers as one does: a unit the image does
    // not have or masks says its condition is "no" and never weighed. Such a
    // unit is passed over; any other must have been weighed and found false.
    let holds = |answers: &str| {
        let stand_in = format!(
            "systemctl() {{ case \"$3:$4\" in {answers} LoadState:*) echo loaded;; \
             ConditionResult:*) echo no;; ConditionTimestampMonotonic:*) echo 5;; esac; }}; \
             {not_run}"
        );
        atomos_testkit::run::command("sh")
            .args(["-c", &stand_in])
            .status()
            .expect("sh runs")
            .success()
    };
    let unknown = "LoadState:systemd-hwdb-update.service) echo not-found;; \
                   ConditionTimestampMonotonic:systemd-hwdb-update.service) echo 0;;";
    let masked = "LoadState:ldconfig.service) echo masked;; \
                  ConditionTimestampMonotonic:ldconfig.service) echo 0;;";
    assert!(holds(""));
    assert!(holds(unknown));
    assert!(holds(masked));
    assert!(holds(&format!("{unknown} {masked}")));
    // A unit the image has whose condition was never weighed, or held.
    assert!(!holds(
        "ConditionTimestampMonotonic:systemd-sysusers.service) echo 0;;"
    ));
    assert!(!holds(
        "ConditionResult:systemd-update-done.service) echo yes;;"
    ));
    assert!(script("system:caches/linker").contains("search cache=/etc/ld.so.cache"));
    assert_eq!(
        by_id("system:caches/catalogue").check,
        Check::CommandOutputContains {
            argv: ["journalctl", "--dump-catalog", ENTRIES_LEFT_OUT]
                .map(str::to_owned)
                .to_vec(),
            needle: "Subject: Entries left out for their number".to_owned(),
        }
    );
    assert_eq!(
        by_id("system:caches/accounts_made").check,
        Check::CommandOutputExcludes {
            argv: ["sh", "-c", "systemd-sysusers --dry-run 2>&1"]
                .map(str::to_owned)
                .to_vec(),
            needle: "Would write".to_owned(),
        }
    );
    for (id, level, broken) in [
        (
            "system:caches/not_remade_at_start",
            Level::Three,
            "rm /etc/.updated",
        ),
        ("system:caches/linker", Level::Three, ": > /etc/ld.so.cache"),
        (
            "system:caches/catalogue",
            Level::Three,
            "/var/lib/systemd/catalog/database",
        ),
        (
            "system:caches/accounts_made",
            Level::Two,
            "/etc/sysusers.d/",
        ),
    ] {
        let claim = by_id(id);
        assert_eq!(claim.level, level, "{id}");
        let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
            panic!("{id}: {:?}", claim.breaker);
        };
        assert!(
            breaks.contains(broken) && !mends.is_empty(),
            "{id}: {breaks}"
        );
    }
}

#[test]
fn derivation_is_deterministic() {
    // §13: the same configuration yields a byte-identical expectation set. Two
    // separate parses, because a stray pointer or hash order would show here.
    let site = "sites:\n  - name: here\n    timezone: Europe/Berlin\n";
    let source = indoc! {"
        description: a gateway
        keyboard: de
        locale: de_DE.UTF-8
    "};
    let first = claims_on(site, source);
    let second = claims_on(site, source);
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
    let site = "sites:\n  - name: here\n    timezone: Europe/Berlin\n";
    let source = indoc! {"
        description: a gateway
        keyboard: de
        locale: de_DE.UTF-8
    "};
    let expectations = claims_on(site, source);
    let unique: BTreeSet<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    assert_eq!(unique.len(), expectations.len(), "duplicate expectation id");
}

#[test]
fn a_description_is_claimed_when_present_and_not_when_absent() {
    let with = claims("description: a gateway\n");
    let claim = with
        .iter()
        .find(|expectation| expectation.id == "identity:pretty_hostname")
        .expect("claimed");
    assert!(
        matches!(&claim.check, Check::FileContains { path, needle }
            if path == "/etc/machine-info" && needle == "PRETTY_HOSTNAME=\"a gateway\""),
        "{:?}",
        claim.check
    );

    let without = claims("");
    assert!(
        !without
            .iter()
            .any(|expectation| expectation.id == "identity:pretty_hostname")
    );
}

/// Requirement: M24.56, the running system names itself atomos with the
/// release that built it -- in os-release and hostnamectl -- and each claim
/// can be shown to fail. Technique: the claims of
/// an empty file. Oracle: the release every program says
/// (`atomos_config::os_release`), and a breaker that changes what each reads.
#[test]
fn the_running_system_is_claimed_to_name_itself_atomos_with_its_release() {
    let expectations = claims("");
    let version = atomos_config::os_release::VERSION;
    let needle = |id: &str| match expectations
        .iter()
        .find(|expectation| expectation.id == id)
        .map(|expectation| (&expectation.check, &expectation.breaker))
    {
        Some((
            Check::CommandOutputContains { needle, .. },
            Breaker::Commands {
                breaks,
                mends,
                outcome: Outcome::Otherwise,
            },
        )) => {
            assert!(
                breaks.contains("/etc/os-release") && breaks.contains("ID=debian"),
                "{breaks}"
            );
            assert!(mends.contains("umount /etc/os-release"), "{mends}");
            needle.clone()
        }
        other => panic!("{id}: {other:?}"),
    };
    assert_eq!(
        needle("identity:named"),
        format!(
            "NAME={0} ID={0} VERSION_ID={version}",
            atomos_config::os_release::NAME
        )
    );
    let pretty = atomos_config::os_release::pretty_name(version);
    assert_eq!(
        needle("identity:hostnamectl"),
        format!("Operating System: {pretty}")
    );
}

/// The project blocks of a router that provides `lan` and reaches the
/// internet by `wan`.
const LAN: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: \
                   192.168.10.0/24\n  - name: wan\n    internet: exposed\n";

/// The file of a router of [`LAN`] whose SSH, answering on `lan`, lets in
/// `users`, as the block writes them, and which says `also` after it.
fn logged_in_to(users: &str, also: &str) -> String {
    format!(
        "vault:\n  unlock: passphrase\nusers:\n  - name: nick\n    service: false\n  - name: \
         ada\n    service: false\nnetworks:\n  - network: lan\n    role: provider\n  - network: \
         wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nssh:\n  reachable_from: [lan]\n  \
         users:\n{users}{also}"
    )
}

/// Requirement: roadmap M18.55, an SSH login is greeted by atomos: the
/// machine's name and its description, as a person meets it --
/// on a terminal, from the first network SSH answers on, as the first
/// account with a key the build made it -- and the claim can be shown to
/// fail. Technique: equivalence partitioning of who logs in, and the claim
/// read whole. Oracle: the greeting's text by hand, and a breaker that
/// binds Debian's text over the file.
#[test]
fn an_ssh_login_is_claimed_to_be_greeted_by_the_machine_and_the_system() {
    let users = "    - user: ada\n      keys: [\"ssh-ed25519 \
                 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\"]\n    - \
                 user: nick\n      keys: [generate]\n    - user: root\n      keys: [generate]\n";
    let expectations = claims_on(LAN, &logged_in_to(users, "description: The cupboard's\n"));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "identity:greeting")
        .expect("claimed");
    // Nick's, the first whose key the build made: ada's is her own, and
    // the test is handed no private half of it.
    assert_eq!(
        claim.check,
        Check::Greets {
            network: "lan".to_owned(),
            account: "nick".to_owned(),
            greeting: "    Machine: gw\nDescription: The cupboard's\n".to_owned(),
        }
    );
    assert_eq!(claim.level, Level::Three);
    let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
        panic!("{claim:?}");
    };
    assert!(
        breaks.contains("Debian GNU/Linux")
            && breaks.contains("mount --bind")
            && breaks.ends_with(" /etc/motd"),
        "{breaks}"
    );
    assert!(mends.starts_with("umount /etc/motd"), "{mends}");
}

/// Requirement: roadmap M18.55 and Q-099, the greeting is claimed where a
/// login meets it and atomos wrote it: not where nobody logs in with a key
/// the test is handed, nor where SSH is off, nor where a copy replaces it;
/// a copy beside it, in `/etc/motd.d`, leaves it claimed. Technique:
/// equivalence partitioning. Oracle: the claim's presence.
#[test]
fn the_greeting_is_claimed_only_where_a_login_meets_atomos_s_text() {
    let greeted = |expectations: Vec<atomos_config::expectations::Expectation>| {
        expectations
            .iter()
            .any(|expectation| expectation.id == "identity:greeting")
    };
    let generated = "    - user: nick\n      keys: [generate]\n";
    assert!(greeted(claims_on(LAN, &logged_in_to(generated, ""))));
    assert!(!greeted(claims_on(
        LAN,
        &logged_in_to(
            "    - user: ada\n      keys: [\"ssh-ed25519 \
             AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\"]\n",
            ""
        )
    )));
    assert!(!greeted(claims("")));
    assert!(!greeted(claims_on(
        LAN,
        &logged_in_to(
            generated,
            "files:\n  - from: ./motd\n    to: /etc/motd\n    replaces_atomos: true\n"
        )
    )));
    assert!(greeted(claims_on(
        LAN,
        &logged_in_to(
            generated,
            "files:\n  - from: ./notice\n    to: /etc/motd.d/notice\n"
        )
    )));
}

/// Requirement: roadmap M18.55 and the coordinator's ruling of 2026-12-29
/// 19:08 (item 6), the greeting's last line names the image's version as
/// `os-release` states it, on every machine atomos greets -- not where a
/// copy replaces the greeting -- and the claim can be shown to fail.
/// Technique: equivalence partitioning, and the command run on a greeting
/// that says the version and on one that says the release. Oracle: the
/// command's exit status against an `os-release` and a greeting by hand.
#[test]
fn the_greeting_is_claimed_to_name_the_version_os_release_states() {
    let versioned = |expectations: Vec<atomos_config::expectations::Expectation>| {
        expectations
            .into_iter()
            .find(|expectation| expectation.id == "identity:greeting_version")
    };
    let claim = versioned(claims("description: The cupboard's\n")).expect("claimed");
    assert_eq!(claim.level, Level::Two);
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("{claim:?}");
    };
    let [shell, flag, script] = &argv[..] else {
        panic!("{argv:?}");
    };
    assert_eq!((shell.as_str(), flag.as_str()), ("sh", "-c"));
    let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
        panic!("{claim:?}");
    };
    assert!(
        breaks.contains(atomos_config::os_release::VERSION) && breaks.contains("mount --bind"),
        "{breaks}"
    );
    assert!(mends.starts_with("umount /etc/motd"), "{mends}");
    // The script, run against files of a test's own: the version os-release
    // says passes, the release put back does not.
    let at = tempfile::tempdir().expect("a directory");
    let release = at.path().join("os-release");
    let greeting = at.path().join("motd");
    std::fs::write(&release, "NAME=atomos\nIMAGE_VERSION=20261230t1200z\n").expect("written");
    let script = script
        .replace("/usr/lib/os-release", &release.to_string_lossy())
        .replace("/etc/motd", &greeting.to_string_lossy());
    let holds = |text: &str| {
        std::fs::write(&greeting, text).expect("written");
        atomos_testkit::run::command("sh")
            .args(["-c", &script])
            .output()
            .expect("sh ran")
            .status
            .success()
    };
    assert!(holds(
        "    Machine: gw\nDescription: The cupboard's\n     System: atomos 20261230t1200z\n"
    ));
    assert!(!holds(&format!(
        "    Machine: gw\nDescription: The cupboard's\n     System: atomos {}\n",
        atomos_config::os_release::VERSION
    )));
    assert!(
        versioned(claims(
            "files:\n  - from: ./motd\n    to: /etc/motd\n    replaces_atomos: true\n"
        ))
        .is_none()
    );
}

#[test]
fn the_domain_is_claimed_to_be_the_machines_own_name() {
    // One claim, the whole name: the machine's own name under the domain,
    // which says the domain was adopted and says it of this machine.
    let expectations = claims_on("domain: office.example.com\n", "");
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "system:fqdn")
        .expect("the domain claim");
    assert_eq!(claim.level, Level::Three, "asking a file is not enough");
    assert_eq!(claim.origin.field(), "domain");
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
    let fqdn = of_gw01("domain: office.example.com\n")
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
    let ids: BTreeSet<String> = claims("")
        .into_iter()
        .map(|expectation| expectation.id)
        .collect();
    assert!(!ids.contains("system:fqdn"), "invented a domain");
}

#[test]
fn the_fully_qualified_name_uses_the_build_name_when_no_hostname_is_declared() {
    let fqdn = claims_on("domain: office.example.com\n", "")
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
    atomos_testkit::run::command(&argv[0])
        .args([&argv[1], &script])
        .status()
        .expect("sh runs")
        .success()
}

/// That `check`, the claim of the partition of an 8 GiB pool `data`, holds
/// on the partition the build named its first member, on whichever disk it
/// is, at its size -- and on nothing else.
fn found_wherever_it_is(check: &Check) {
    use atomos_image::disk::{BOOT_DISK, ESP, SLOT_NAMES, SYSTEM, VERITY};

    let sector = |bytes: u64| bytes / 512;
    let sectors = sector(8 << 30);
    let part = |device, name, size| (device, "partition", name, size);
    // A boot disk as the installer lays it out (decisions 0061, 0067): the
    // ESP, then the two slots, each partition named for where it lies.
    let [a, a_verity, b, b_verity] = SLOT_NAMES;
    let slots = [
        ("vda", "disk", "", sector(BOOT_DISK) + sectors),
        part("vda1", "EFI System", sector(ESP)),
        part("vda2", a, sector(SYSTEM)),
        part("vda3", a_verity, sector(VERITY)),
        part("vda4", b, sector(SYSTEM)),
        part("vda5", b_verity, sector(VERITY)),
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
    let vm = claims(indoc! {"
        target: vm
        pools:
          - name: data
            capacity: 8GiB
            disks: 1
            datasets: [{ name: work, path: /srv/work }]
    "});
    let find = |id: &str| {
        vm.iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id} is missing"))
    };

    assert!(matches!(
        &find("output:built/uki").check,
        Check::ArtefactExists { kind } if kind == "uki"
    ));
    let Check::FileContains { path, needle } = &find("target:vm/serial_console").check else {
        panic!("a file claim");
    };
    assert_eq!(
        (path.as_str(), needle.as_str()),
        ("/proc/cmdline", "console=ttyS0")
    );

    // The pool's partition is the one the installer named its first
    // member, wherever the table puts it -- after the ESP and the two slots,
    // vda6, today -- at the size the configuration gave it, in the kernel's
    // 512-byte units whatever the disk's own sectors; and the claim points
    // at the line the size was written on.
    let partition = find("target:vm/partition/data");
    assert_eq!(partition.origin.field(), "pools.capacity");
    assert_eq!(partition.origin.line(), Some(4));
    found_wherever_it_is(&partition.check);

    // And it claims neither firmware blobs nor microcode, which a virtual
    // machine is built without (Q-521) -- the booted machine is what found
    // the firmware claim being made of it -- and still the revision its
    // processor runs.
    for taken in [
        "base:firmware",
        "base:microcode/intel",
        "base:microcode/amd",
    ] {
        assert!(
            !vm.iter().any(|expectation| expectation.id == taken),
            "{taken}"
        );
    }
    assert!(
        vm.iter()
            .any(|expectation| expectation.id == "base:microcode/revision")
    );
    let real = claims("");
    assert!(
        real.iter()
            .any(|expectation| expectation.id == "base:firmware")
    );

    // A stateless one has no partitions to claim.
    let stateless = claims("target: vm\n");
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
        let source = format!("locale: {written}\n");
        let compiled = claims(&source)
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

/// Verifies: REQ-CLI-297. Technique: partition. Oracle: specification (decision
/// 0413 point 6; D-20261229-2100-4).
#[test]
fn every_machine_claims_its_command_line_english_and_a_foreign_one_its_words() {
    // Every machine asks run0's session for its environment: LANG the
    // command line's locale and no other variable that chooses one. A
    // machine whose language is not English asks besides for a foreign
    // program's error and the formats, which only its own words could
    // make other; English machines and the C library's own have none.
    let command_line = |source: &str| -> Vec<(String, Check, Breaker)> {
        claims(source)
            .into_iter()
            .filter(|claim| claim.id.starts_with("system:locale/command_line/"))
            .inspect(|claim| assert_eq!(claim.level, Level::Three, "{}", claim.id))
            .map(|claim| (claim.id, claim.check, claim.breaker))
            .collect()
    };
    // Each claim one program in run0's session, its own words, no shell.
    let run0 = |words: &[&str]| {
        std::iter::once("run0")
            .chain(words.iter().copied())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    // glibc's `locale`, every variable but LANG unset: its own order, each
    // category LANG's value between quotes.
    let said = "LANG=C.UTF-8\nLANGUAGE=\nLC_CTYPE=\"C.UTF-8\"\nLC_NUMERIC=\"C.UTF-8\"\n\
                LC_TIME=\"C.UTF-8\"\nLC_COLLATE=\"C.UTF-8\"\nLC_MONETARY=\"C.UTF-8\"\n\
                LC_MESSAGES=\"C.UTF-8\"\nLC_PAPER=\"C.UTF-8\"\nLC_NAME=\"C.UTF-8\"\n\
                LC_ADDRESS=\"C.UTF-8\"\nLC_TELEPHONE=\"C.UTF-8\"\nLC_MEASUREMENT=\"C.UTF-8\"\n\
                LC_IDENTIFICATION=\"C.UTF-8\"\nLC_ALL=\n";
    for (source, locale) in [("", "C.UTF-8"), ("locale: en_GB.UTF-8\n", "en_GB.UTF-8")] {
        let claimed = command_line(source);
        let [(id, Check::CommandOutputContains { argv, needle }, breaker)] = claimed.as_slice()
        else {
            panic!("{source:?}: {claimed:?}");
        };
        assert_eq!(id, "system:locale/command_line/environment");
        assert_eq!(needle, said);
        assert_eq!(*argv, run0(&["locale"]));
        assert_eq!(
            *breaker,
            atomos_config::expectations::command_line_broken(&["LC_MESSAGES"], locale)
        );
    }
    let german = command_line("locale: de_DE.UTF-8\n");
    let broken =
        |variable| atomos_config::expectations::command_line_broken(&[variable], "de_DE.UTF-8");
    assert_eq!(
        german,
        [
            (
                "system:locale/command_line/environment".to_owned(),
                Check::CommandOutputContains {
                    argv: run0(&["locale"]),
                    needle: said.to_owned(),
                },
                broken("LC_MESSAGES"),
            ),
            (
                "system:locale/command_line/messages".to_owned(),
                Check::CommandRefused {
                    argv: run0(&["ls", "/nonexistent"]),
                    needle: "cannot access '/nonexistent': No such file or directory".to_owned(),
                },
                broken("LC_MESSAGES"),
            ),
            (
                "system:locale/command_line/numbers".to_owned(),
                Check::CommandOutputContains {
                    argv: run0(&["/usr/bin/printf", "[%.1f]", "3.5"]),
                    needle: "[3.5]".to_owned(),
                },
                broken("LC_NUMERIC"),
            ),
            (
                "system:locale/command_line/dates".to_owned(),
                Check::CommandOutputContains {
                    argv: run0(&["date", "-u", "-d", "@0", "+[%A %B]"]),
                    needle: "[Thursday January]".to_owned(),
                },
                broken("LC_TIME"),
            ),
        ]
    );
}

/// Verifies: REQ-CLI-297. Technique: scenario. Oracle: specification.
#[test]
fn the_command_line_s_breaker_puts_the_machine_s_locale_back_and_its_mend_the_file() {
    // Run as written, against a copy of the file under a directory of the
    // test's own: the machine's locale after the file's last line, in each
    // variable named, and the file put back byte for byte.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-command-line-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let file = at.join(atomos_config::schema::COMMAND_LINE_LOCALE.trim_start_matches('/'));
    std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
    std::fs::create_dir_all(at.join("run")).expect("made");
    let rules = atomos_config::schema::command_line_locale();
    std::fs::write(&file, &rules).expect("written");
    // The one PAM line that reads it, pam_env with this file alone.
    assert_eq!(
        atomos_config::schema::command_line_session(),
        "session\trequired\tpam_env.so readenv=0 user_readenv=0 \
         conffile=/etc/security/command-line-locale.conf"
    );
    let run = |command: &str| {
        let command = command
            .replace("/etc/", &format!("{}/etc/", at.display()))
            .replace("/run/", &format!("{}/run/", at.display()));
        let status = atomos_testkit::run::command("sh")
            .args(["-c", &command])
            .status()
            .expect("sh runs");
        assert!(status.success(), "{command}");
    };
    let Breaker::Commands { breaks, mends, .. } =
        atomos_config::expectations::command_line_broken(&["LC_TIME", "LC_NUMERIC"], "de_DE.UTF-8")
    else {
        panic!("the module's commands");
    };
    run(&breaks);
    assert_eq!(
        std::fs::read_to_string(&file).expect("readable"),
        format!("{rules}LC_TIME OVERRIDE=de_DE.UTF-8\nLC_NUMERIC OVERRIDE=de_DE.UTF-8\n")
    );
    run(&mends);
    assert_eq!(std::fs::read_to_string(&file).expect("readable"), rules);
}

/// The claim `system:openssl-policy` of every image, its script and what
/// it is to say.
fn openssl_policy() -> (String, String, Breaker) {
    let claim = claims("")
        .into_iter()
        .find(|expectation| expectation.id == "system:openssl-policy")
        .expect("every image asks its OpenSSL configuration");
    assert_eq!(claim.level, Level::Three);
    let Check::CommandOutputContains { argv, needle } = claim.check else {
        panic!("{:?}", claim.check);
    };
    let [shell, c, script] = argv.as_slice() else {
        panic!("{argv:?}");
    };
    assert_eq!((shell.as_str(), c.as_str()), ("sh", "-c"));
    (script.clone(), needle, claim.breaker)
}

/// What the claim's script says on this machine, OpenSSL reading `file`
/// as its configuration; and, for a failure to name, how it ended and its
/// trace (`sh -x`: each command as it ran, on standard error).
fn said_under(script: &str, file: &std::path::Path) -> (String, String) {
    let ran = atomos_testkit::run::Run::new("timeout")
        .args(["60", "sh", "-xc", script])
        .env("OPENSSL_CONF", file)
        // `timeout` ends it within 60 s, past the testkit's strictest bound.
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("the script run");
    (
        String::from_utf8_lossy(&ran.stdout).into_owned(),
        format!("{}\n{}", ran.status, String::from_utf8_lossy(&ran.stderr)),
    )
}

/// Verifies: REQ-SEC-245. Technique: differential -- the claim's own
/// script, run by this machine's OpenSSL under the machine's configuration
/// and under an empty one, which is what the claim's breaker lays over it.
/// Oracle: the page of OpenSSL 3.5.10's `s_server -www` as Debian 13 ships
/// it, measured on 2026-12-27 under the machine's file (the policy's two
/// suites alone in common, its groups in its order) and with no file read
/// (the suite of 128 bits beside them, OpenSSL's groups with `ffdhe2048`).
#[test]
fn every_image_asks_its_openssl_what_a_program_that_says_nothing_offers() {
    let (script, needle, breaker) = openssl_policy();
    assert_eq!(
        needle,
        "Ciphers common between both SSL end points:\n\
         TLS_AES_256_GCM_SHA384     TLS_CHACHA20_POLY1305_SHA256\n\
         Supported groups: SecP384r1MLKEM1024:X25519MLKEM768\n"
    );
    assert_eq!(
        breaker,
        Breaker::Commands {
            breaks: "mount --bind /dev/null /etc/ssl/openssl.cnf".to_owned(),
            mends: "umount /etc/ssl/openssl.cnf".to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    let temporary = tempfile::Builder::new()
        .prefix("atomos-openssl-policy-")
        .tempdir()
        .expect("a directory of the test's own");
    let machine = temporary.path().join("openssl.cnf");
    std::fs::write(&machine, atomos_cryptography::tls::system::configuration()).expect("written");
    let (said, ended) = said_under(&script, &machine);
    assert!(said.contains(&needle), "{said}\n{ended}");
    // What the breaker lays over the file.
    let (said, ended) = said_under(&script, std::path::Path::new("/dev/null"));
    assert!(
        said.starts_with(
            "Ciphers common between both SSL end points:\n\
             TLS_AES_256_GCM_SHA384     TLS_CHACHA20_POLY1305_SHA256 TLS_AES_128_GCM_SHA256"
        ) && said.contains(":ffdhe2048"),
        "{said}\n{ended}"
    );
}
