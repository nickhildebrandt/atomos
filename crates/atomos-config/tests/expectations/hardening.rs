// SPDX-License-Identifier: Apache-2.0

//! The standing hardening every image claims, and forwarding.

use std::collections::BTreeSet;

use atomos_config::error::Location;
use atomos_config::expectations::{
    Breaker, Check, GRAPHICS_DEVICE_RULES, Level, Origin, PTRACE_SCOPE, PtraceScope,
    UDF_SIGNATURES, UDISKS_PACKAGE, UNDRIVEN_GRAPHICS_RULES, Why, blocklist, graphics_device_rules,
    kernel_command_line, udisks_declared, udisks_mount_options, undriven_graphics_rules,
};
use atomos_test_world::answer::Outcome;
use indoc::indoc;
use proptest::prelude::*;

use super::common::claims::{claim, claims, claims_on};
use super::common::projects::alone;

#[test]
fn every_image_claims_the_standing_hardening() {
    // None of it is configurable, which is exactly why it needs claiming: an
    // unchecked promise is a sentence in a document.
    let expectations = claims("");
    let ids: Vec<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .collect();
    for facet in [
        "hardening:syncookies",
        "hardening:rp_filter/all",
        "hardening:redirects/accept",
        "hardening:redirects/secure",
        "hardening:source_route",
        // The default for an interface made later, which the module writes
        // too (archreview-r5 R5-6: written, and once asked by no claim).
        "hardening:source_route/default",
        "hardening:martians",
        "hardening:aslr",
        "hardening:kptr",
        "hardening:dmesg",
        "hardening:ipv6/all",
        // What replaced the module lock (§12, Q-064): the kernel refuses what
        // is unsigned and what is blocked, and squashfs is not blocked.
        "hardening:modules/signed_only",
        "hardening:modules/lockdown",
        "hardening:modules/blocked",
        "hardening:blocked/not_squashfs",
    ] {
        assert!(ids.contains(&facet), "missing {facet}");
    }
    assert!(
        !ids.iter().any(|id| id.contains("modules_locked")),
        "module loading is open on purpose; a claim that it is locked would fail on every \
         machine for the right reason"
    );
}

#[test]
fn the_blocklist_is_asked_of_the_kernel_and_squashfs_stays_loadable() {
    let expectations = claims("");
    let find = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id}"))
    };

    // What the kernel took from its command line, the whole list: the
    // parameter it compares every module's name with, root's alone to read,
    // and set only as it boots.
    let blocked = find("hardening:modules/blocked");
    assert_eq!(
        blocked.check,
        Check::FileEquals {
            path: "/sys/module/kernel/parameters/module_blacklist".to_owned(),
            content: blocklist::LISTED.to_owned(),
        }
    );
    assert_eq!(blocked.level, Level::Two);
    let Breaker::Unbreakable(why, said) = &blocked.breaker else {
        panic!("a word of the command line, which only a boot sets");
    };
    assert_eq!(*why, Why::SetAtStart);
    assert!(said.contains("testkit's guest"), "{said}");

    // And the one module the owner said must stay: the image is a squashfs,
    // and it is always loaded, so it is asked of modprobe's configuration --
    // a dry run of a loaded module prints nothing whatever is configured.
    let Check::CommandSucceeds { argv } = &find("hardening:blocked/not_squashfs").check else {
        panic!("a yes or no");
    };
    let script = argv.last().expect("a script");
    assert!(script.contains("modprobe --showconfig"), "{script}");
    assert!(!script.contains("--dry-run"), "{script}");
    assert!(script.contains("(install|blacklist) squashfs"), "{script}");

    // The kernel is asked about signatures, not the command line that set them.
    let Check::FileContains { path, needle } = &find("hardening:modules/signed_only").check else {
        panic!("a file claim");
    };
    assert_eq!(path, "/sys/module/module/parameters/sig_enforce");
    assert_eq!(needle, "Y");
}

#[test]
fn udf_is_mounted_read_only_by_the_kernel_and_by_udisks() {
    // Q-636: UDF comes off the blocklist on every machine, mounted
    // read-only alone; HFS+ stays blocked.
    let expectations = claims("");
    let find = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id}"))
    };

    let kernel = find("hardening:filesystems/udf_read_only");
    // Written and mounted under the runtime directory, in memory.
    assert_eq!(
        kernel.check,
        Check::UdfMountedReadOnly {
            directory: "/run".to_owned()
        }
    );
    assert_eq!(kernel.level, Level::Three);
    // Broken by blocking it again, the driver its own mount loaded taken
    // out; mended by taking the block away.
    let (breaks, mends, outcome) = crate::common::claims::commands(&kernel.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert!(
        breaks.starts_with("printf 'blacklist udf\\n' > "),
        "{breaks}"
    );
    assert!(breaks.contains("rmmod udf"), "{breaks}");
    assert_eq!(mends, "rm /etc/modprobe.d/zz-atomos-broken-udf.conf");
    assert!(
        breaks.contains("> /etc/modprobe.d/zz-atomos-broken-udf.conf"),
        "{breaks}"
    );

    // udisks: claimed where the configuration installs it, its package
    // named in `packages`, at that line -- and on no other machine, which
    // carries no file only udisks reads (decision 0203).
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "hardening:filesystems/udisks_udf_read_only"),
        "a machine without udisks is claimed to tell it something"
    );
    let with_udisks = claims("packages:\n  - vim\n  - udisks2\n");
    let told = with_udisks
        .iter()
        .find(|expectation| expectation.id == "hardening:filesystems/udisks_udf_read_only")
        .expect("udisks's claim where its package is declared");
    assert_eq!(
        told.origin,
        Origin::at("packages", Location { line: 3, column: 5 })
    );
    assert_eq!(told.level, Level::Two);
    // The whole file, so that a line allowing `rw` again -- in
    // `[defaults]`, for UDF, or for UDF named on another signature, before
    // the lines that refuse it or after them -- fails the claim.
    let text = udisks_mount_options();
    assert_eq!(
        told.check,
        Check::FileEquals {
            path: "/etc/udisks2/mount_options.conf".to_owned(),
            content: text.trim().to_owned(),
        }
    );
    assert_eq!(told.breaker, Breaker::OfItsKind);
    let defaults = "allow=exec,noexec,nodev,nosuid,atime,noatime,nodiratime,relatime,\
                    strictatime,lazytime,ro,sync,dirsync,noload,acl,nosymfollow\n";
    assert!(text.contains(&format!("[defaults]\n{defaults}")), "{text}");
    assert!(
        text.contains("\nudf_defaults=uid=$UID,gid=$GID,iocharset=utf8,ro\n"),
        "{text}"
    );
    for signature in UDF_SIGNATURES {
        assert!(
            text.contains(&format!(
                "\n{signature}:udf_defaults=uid=$UID,gid=$GID,iocharset=utf8,ro\n"
            )),
            "{signature}"
        );
    }
    assert!(text.starts_with("# Written by atomos: "), "{text}");

    // And HFS+ is still on the list the kernel is asked about, UDF not.
    let listed: Vec<&str> = blocklist::LISTED.split(',').collect();
    assert!(listed.contains(&"hfsplus"), "{listed:?}");
    assert!(!listed.contains(&"udf"), "{listed:?}");
}

#[test]
fn udisks_is_declared_by_its_package_named_whole_in_packages() {
    // The one declaration the file and its claim follow: `udisks2` itself in
    // `packages`, whole -- a package whose name only begins or ends with it
    // is another package.
    assert_eq!(UDISKS_PACKAGE, "udisks2");
    for (source, line) in [
        ("packages:\n  - udisks2\n", Some(2)),
        ("packages:\n  - vim\n  - udisks2\n", Some(3)),
        ("", None),
        ("packages:\n  - udisks2-btrfs\n  - libudisks2-0\n", None),
    ] {
        let config = alone(source).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let declared = udisks_declared(&config);
        assert_eq!(
            declared.map(|package| package.defined.line()),
            line,
            "{source:?}"
        );
        assert!(
            declared.is_none_or(|package| package.value == "udisks2"),
            "{source:?}"
        );
    }
}

#[test]
fn every_word_that_hardens_the_kernel_is_asked_of_the_running_kernel() {
    // Asked of what the kernel reports, says or does -- never of
    // `/proc/cmdline`, which keeps a word the kernel did not understand as
    // faithfully as one it did.
    let expectations = claims("");
    let find = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id} is not claimed"))
    };
    let mut asked = BTreeSet::new();
    let line = kernel_command_line(PtraceScope::Administrators);
    for word in &line {
        let id = match *word {
            "lockdown=integrity" => "hardening:modules/lockdown",
            "module.sig_enforce=1" => "hardening:modules/signed_only",
            blocklist::WORD => "hardening:modules/blocked",
            "init_on_alloc=1" => "hardening:kernel/init_on_alloc",
            "init_on_free=1" => "hardening:kernel/init_on_free",
            "slab_nomerge" => "hardening:kernel/slab_nomerge",
            "page_alloc.shuffle=1" => "hardening:kernel/page_alloc_shuffle",
            "vsyscall=none" => "hardening:kernel/vsyscall",
            "iommu.passthrough=0" => "hardening:kernel/iommu_translated",
            "iommu.strict=1" => "hardening:kernel/iommu_strict",
            // What it is for, asked of the groups: Intel's integrated GPU
            // translated as every other device.
            "intel_iommu=on" => "hardening:kernel/devices_translated",
            "proc_mem.force_override=never" | "proc_mem.force_override=ptrace" => {
                "hardening:kernel/proc_mem"
            }
            "kfence.sample_interval=100" => "hardening:kernel/kfence",
            "kfence.deferrable=1" => "hardening:kernel/kfence_deferrable",
            "ia32_emulation=0" => "hardening:kernel/ia32",
            // The three the kernel reports nowhere: where a system call's
            // stack starts, and whether a copy was checked, are the kernel's
            // alone to see; and the EFI stub's, which says nothing and is
            // gone when the kernel runs -- atomos-testkit's QEMU test reads
            // what it did to a bridge in QEMU's own trace of the machine.
            "randomize_kstack_offset=on" | "hardened_usercopy=1" | "efi=disable_early_pci_dma" => {
                continue;
            }
            // The EFI stub's too, whose effect only an AMD processor with
            // SME the firmware allows shows: judged there, on the running
            // image, by the hardware's rule `memory-readable-after-reset`
            // -- no machine of `atomos test` has SME.
            "mem_encrypt=on" => continue,
            other => panic!("{other}: a word of the command line no claim asks the kernel about"),
        };
        let claim = find(id);
        assert!(
            !format!("{:?}", claim.check).contains("/proc/cmdline"),
            "{id} reads the line back"
        );
        asked.insert(id);
    }
    // And the line as a whole: every word the last of its name on it
    // (decision 0102), the one claim that reads it back.
    asked.insert("hardening:kernel/command_line");
    // And no claim is left over from a word that went.
    let claimed: BTreeSet<&str> = expectations
        .iter()
        .map(|expectation| expectation.id.as_str())
        .filter(|id| id.starts_with("hardening:kernel/"))
        .collect();
    assert_eq!(
        claimed,
        asked
            .iter()
            .copied()
            .filter(|id| id.starts_with("hardening:kernel/"))
            .collect()
    );

    // The one a running machine can change is changed, and set back to the
    // command line's own value -- the value the claim asks for.
    let kfence = find("hardening:kernel/kfence");
    let Check::FileEquals { path, content } = &kfence.check else {
        panic!("a file claim");
    };
    assert!(line.contains(&format!("kfence.sample_interval={content}").as_str()));
    let (breaks, mends, outcome) = crate::common::claims::commands(&kfence.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert_eq!(breaks, &format!("echo 0 > {path}"));
    assert_eq!(mends, &format!("echo {content} > {path}"));
    // The rest are read once, as the kernel boots.
    for id in claimed.iter().filter(|id| **id != kfence.id) {
        assert!(matches!(find(id).breaker, Breaker::Unbreakable(..)), "{id}");
    }
}

/// Verifies: REQ-PERIPHERAL-101. Technique: partition. Oracle:
/// specification.
///
/// Every image boots with the words that keep a device's DMA from memory:
/// the IOMMU translating strictly, Intel's integrated GPU with every other
/// device, and the EFI stub clearing the bridges' bus master bit before the
/// IOMMU is on. No QEMU machine has an integrated GPU, and no running
/// kernel reports the stub's word, so only the line itself shows either
/// gone.
#[test]
fn every_image_boots_with_the_words_that_keep_dma_from_memory() {
    for word in [
        "iommu.passthrough=0",
        "iommu.strict=1",
        "intel_iommu=on",
        "efi=disable_early_pci_dma",
    ] {
        assert!(
            kernel_command_line(PtraceScope::Administrators).contains(&word),
            "{word} is not on the line"
        );
    }
}

/// Verifies: M4.202. Technique: scenario. Oracle: specification.
///
/// Every image's line asks the EFI stub for AMD's SME (`mem_encrypt=on`,
/// Linux 7.3.10's `drivers/firmware/efi/libstub/efi-stub-helper.c`:86-91),
/// and nothing after it takes the word back. No QEMU machine has SME and no
/// running kernel reports the stub's word, so only the line shows it gone;
/// where it counts the hardware's `memory-readable-after-reset` says it.
#[test]
fn every_image_asks_the_efi_stub_for_amd_s_memory_encryption() {
    for scope in [PtraceScope::Descendants, PtraceScope::Administrators] {
        let words: Vec<&str> = kernel_command_line(scope)
            .into_iter()
            .filter(|word| word.starts_with("mem_encrypt="))
            .collect();
        assert_eq!(words, ["mem_encrypt=on"], "{scope:?}");
    }
}

#[test]
fn forwarding_is_claimed_on_only_where_a_network_is_run() {
    // A consumer-only machine that forwards is a router nobody asked for.
    let laptop = claims_on(
        "networks:\n  - name: office\n    internet: none\n",
        "networks:\n  - network: office\n",
    );
    let claim = laptop
        .iter()
        .find(|expectation| expectation.id == "hardening:ip_forward")
        .expect("the forwarding claim");
    assert_eq!(
        claim.check,
        Check::KernelSetting {
            name: "net.ipv4.ip_forward".to_owned(),
            value: "0".to_owned(),
            held: true,
        },
        "a machine that runs no network does not forward"
    );
    assert_eq!(claim.breaker, Breaker::OfItsKind);

    let router = claims_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: private
                vlan: 130
                range: 192.168.10.0/24
              - name: wan
                internet: exposed
        "},
        indoc! {"
            vault:
              unlock: passphrase
            networks:
              - network: private
                role: provider
              - network: wan
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
        "},
    );
    let claim = router
        .iter()
        .find(|expectation| expectation.id == "hardening:ip_forward")
        .expect("the forwarding claim");
    assert_eq!(
        claim.check,
        Check::KernelSetting {
            name: "net.ipv4.ip_forward".to_owned(),
            value: "1".to_owned(),
            held: true,
        },
        "a machine that runs a network is a router"
    );
}

/// The claim that no snakeoil pair is there, as every image derives it.
fn no_snakeoil() -> atomos_config::expectations::Expectation {
    claims("")
        .into_iter()
        .find(|expectation| expectation.id == "hardening:no_snakeoil")
        .expect("every image claims there is no snakeoil pair")
}

#[test]
fn every_image_claims_no_snakeoil_pair_and_one_placed_breaks_it() {
    // The cryptography standard of 2026-12-13: ssl-cert's pair is not made,
    // in the image or on the machine -- asked on every image, ssl-cert or
    // not, of the machine's own root.
    let claim = no_snakeoil();
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command's answer: {:?}", claim.check);
    };
    assert_eq!(argv[..2], ["sh", "-c"]);
    assert_eq!(argv[3..], ["sh", "/"], "asked of the machine's own root");
    for asked in [
        "\"$ssl/private/ssl-cert-snakeoil.key\"",
        "\"$ssl/certs/ssl-cert-snakeoil.pem\"",
        "-lname ssl-cert-snakeoil.pem",
        "-lname '*/ssl-cert-snakeoil.pem'",
    ] {
        assert!(argv[2].contains(asked), "{asked:?} in {}", argv[2]);
    }
    assert!(!argv[2].contains("Package: ssl-cert"), "on every image");
    let (breaks, mends, outcome) = crate::common::claims::commands(&claim.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert_eq!(breaks, "touch /etc/ssl/certs/ssl-cert-snakeoil.pem");
    assert_eq!(mends, "rm -f /etc/ssl/certs/ssl-cert-snakeoil.pem");
}

/// The claim inside `check`, a question of `layer` asked by
/// `atomos-testd confinement`, once the refusals it declares around it are
/// the ends its question makes of its child on purpose: the seccomp
/// question's child ended by its filter at `mmap` and at `gettid`, each
/// declared, so that `hardening:nothing_refused` counts neither; none for
/// Landlock's, which Debian's 6.12 records no refusal of.
fn declared_around<'c>(mut check: &'c Check, layer: &str) -> &'c Check {
    let mut declared = Vec::new();
    while let Check::Provoking { provoked, claim } = check {
        declared.push(provoked.fields().map(str::to_owned));
        check = &**claim;
    }
    let ended: &[&str] = if layer == "seccomp" {
        &["mmap", "gettid"]
    } else {
        &[]
    };
    let wanted: Vec<[String; 3]> = ended
        .iter()
        .map(|&call| ["seccomp", "kill_process", call].map(str::to_owned))
        .collect();
    assert_eq!(declared, wanted, "{layer}: the ends its question provokes");
    check
}

#[test]
fn every_image_claims_the_kernel_lays_a_helper_s_layers_and_a_refused_call_breaks_each() {
    // Decision 0139: Landlock's ABI and a seccomp filter, asked of the
    // running kernel by a process of a user of its own in a transient
    // unit; broken by a drop-in over that unit that refuses the call, and
    // mended by taking it away.
    let expectations = claims("");
    for (layer, call) in [
        ("landlock", "landlock_create_ruleset"),
        ("seccomp", "seccomp"),
    ] {
        let id = format!("hardening:confinement/{layer}");
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("every image claims {id}"));
        // A unit of its own for each run, the shell's process ID after the
        // layer's prefix, which the breaker's drop-in is laid over.
        let unit = format!("atomos-confinement-{layer}-.service");
        let Check::CommandSucceeds { argv } = declared_around(&claim.check, layer) else {
            panic!("a command's answer: {:?}", claim.check);
        };
        assert_eq!(
            argv,
            &[
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "exec systemd-run --quiet --wait --pipe --collect \
                     --unit=atomos-confinement-{layer}-$$.service --property=DynamicUser=yes \
                     /usr/lib/atomos/atomos-testd confinement {layer}"
                ),
            ]
        );
        let Breaker::Refusing {
            breaks,
            mends,
            outcome,
            provoked,
        } = &claim.breaker
        else {
            panic!("broken by a drop-in: {:?}", claim.breaker);
        };
        assert_eq!(*outcome, Outcome::Otherwise);
        assert_eq!(provoked.fields(), ["seccomp", "errno", call]);
        let file = format!("'/run/systemd/system/{unit}.d/atomos-broken.conf'");
        assert!(breaks.contains(&file), "{breaks}");
        assert!(
            breaks.contains(&format!(
                "[Service]\nSystemCallFilter=~{call}\nSystemCallErrorNumber=EPERM\n"
            )),
            "{breaks}"
        );
        assert!(breaks.ends_with("systemctl daemon-reload"), "{breaks}");
        assert_eq!(mends, &format!("rm {file} && systemctl daemon-reload"));
    }
}

/// Verifies: REQ-SEC-251. Technique: partition. Oracle: specification.
///
/// Every image holds the kernel's `io_uring` switch at 2 -- read back under
/// `/proc/sys` by the test daemon, broken by another value as its kind is
/// -- and claims its effect for each
/// kind of process the switch tells apart: root's transient unit, holding
/// every capability, and the overflow user's (65534), holding none, each
/// asking the kernel through the test daemon, each broken by the switch at
/// 0, the kernel's default, and mended at 2 (D-20261227-1555-9). One
/// machine of nothing but its name: the claims of every example, which the
/// goldens hold, say the same of each kind.
#[test]
fn every_image_holds_io_uring_s_switch_at_2_and_claims_its_refusal_to_root_and_to_a_user() {
    let expectations = claims("");
    let switch = claim(&expectations, "hardening:io_uring");
    assert_eq!(switch.level, Level::Three);
    assert_eq!(
        switch.check,
        Check::KernelSetting {
            name: "kernel.io_uring_disabled".to_owned(),
            value: "2".to_owned(),
            held: true,
        }
    );
    assert_eq!(switch.breaker, Breaker::OfItsKind);
    for (side, argv) in [
        (
            "privileged",
            &[
                "systemd-run",
                "--quiet",
                "--wait",
                "--pipe",
                "--collect",
                "/usr/lib/atomos/atomos-testd",
                "io-uring",
                "privileged",
            ][..],
        ),
        (
            "unprivileged",
            &[
                "systemd-run",
                "--quiet",
                "--wait",
                "--pipe",
                "--collect",
                "--uid=65534",
                "--gid=65534",
                "/usr/lib/atomos/atomos-testd",
                "io-uring",
                "unprivileged",
            ][..],
        ),
    ] {
        let refused = claim(&expectations, &format!("hardening:io_uring/refused/{side}"));
        assert_eq!(refused.level, Level::Three);
        assert_eq!(refused.origin, Origin::defaulted("hardening"));
        assert_eq!(
            refused.check,
            Check::CommandSucceeds {
                argv: argv.iter().map(|word| (*word).to_owned()).collect(),
            }
        );
        assert_eq!(
            refused.breaker,
            Breaker::Commands {
                breaks: "echo '0' > '/proc/sys/kernel/io_uring_disabled'".to_owned(),
                mends: "echo '2' > '/proc/sys/kernel/io_uring_disabled'".to_owned(),
                outcome: Outcome::Otherwise,
            }
        );
    }
}

#[test]
fn every_image_claims_a_unit_lets_the_helpers_its_program_confines_lay_their_layers() {
    // Initstudy F-I1, decision 0323: each layer laid by a helper of a user
    // of its own in a transient unit of the very walls the manifest
    // compiler writes for a program whose helpers confine themselves --
    // `@sandbox` allowed after the baseline's set and before what is
    // refused -- and broken by a drop-in that refuses it `@sandbox` again,
    // which leaves the helper the baseline's set alone.
    let expectations = claims("");
    for layer in ["landlock", "seccomp"] {
        let id = format!("hardening:confined_helpers/{layer}");
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("every image claims {id}"));
        let Check::CommandSucceeds { argv } = declared_around(&claim.check, layer) else {
            panic!("a command's answer: {:?}", claim.check);
        };
        let unit = format!("atomos-helpers-{layer}");
        assert_eq!(
            argv[..7],
            [
                "systemd-run".to_owned(),
                "--quiet".to_owned(),
                "--wait".to_owned(),
                "--pipe".to_owned(),
                "--collect".to_owned(),
                format!("--unit={unit}.service"),
                "--property=DynamicUser=yes".to_owned(),
            ]
        );
        assert_eq!(
            argv[argv.len() - 3..],
            [
                "/usr/lib/atomos/atomos-testd".to_owned(),
                "confinement".to_owned(),
                layer.to_owned(),
            ]
        );
        // Between them the walls, each a line of the unit's as said.
        let filters: Vec<&str> = argv
            .iter()
            .filter_map(|word| word.strip_prefix("--property=SystemCallFilter="))
            .collect();
        assert!(
            !argv
                .iter()
                .any(|word| word.starts_with("--property=PrivateTmp=")),
            "{argv:?}"
        );
        assert_eq!(
            filters,
            [
                "@system-service memfd_secret",
                "@sandbox",
                "~@privileged",
                "~@resources"
            ]
        );
        for wall in [
            "--property=NoNewPrivileges=yes",
            "--property=RestrictAddressFamilies=AF_UNIX",
            // systemd-run takes `disconnected` by the setting's D-Bus name
            // alone.
            "--property=PrivateTmpEx=disconnected",
            "--property=SystemCallErrorNumber=EPERM",
        ] {
            assert!(argv.iter().any(|word| word == wall), "{wall}: {argv:?}");
        }
        let Breaker::Refusing {
            breaks,
            mends,
            outcome,
            provoked,
        } = &claim.breaker
        else {
            panic!("broken by a drop-in: {:?}", claim.breaker);
        };
        assert_eq!(*outcome, Outcome::Otherwise);
        // The call the layer begins with, answered `EPERM` by the unit's
        // filter, declared.
        let call = if layer == "landlock" {
            "landlock_create_ruleset"
        } else {
            "seccomp"
        };
        assert_eq!(provoked.fields(), ["seccomp", "errno", call]);
        let file = format!("'/run/systemd/system/{unit}.service.d/atomos-broken.conf'");
        assert!(breaks.contains(&file), "{breaks}");
        assert!(
            breaks.contains("[Service]\nSystemCallFilter=~@sandbox\n"),
            "{breaks}"
        );
        assert_eq!(mends, &format!("rm {file} && systemctl daemon-reload"));
    }
}

#[test]
fn the_command_line_claim_asks_for_every_word_that_hardens_the_kernel() {
    let expectations = claims("");
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "hardening:kernel/command_line")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command's answer");
    };
    assert_eq!(argv[..2], ["sh", "-c"]);
    assert_eq!(argv[3], "/proc/cmdline");
    assert_eq!(argv[4..], kernel_command_line(PtraceScope::Administrators));
    assert!(matches!(claim.breaker, Breaker::Unbreakable(..)));

    // With a desktop session, the line its scope decides (Q-577).
    let desktop = claims(&a_configuration_of(&[Part::DesktopSession]));
    let Check::CommandSucceeds { argv } =
        &super::common::claims::claim(&desktop, "hardening:kernel/command_line").check
    else {
        panic!("a command's answer");
    };
    assert_eq!(argv[4..], kernel_command_line(PtraceScope::Descendants));
}

#[test]
#[ignore = "an oracle: needs the pinned sh, tr and sed, and the mechanism stage runs it"]
fn the_command_line_claim_fails_where_a_word_is_taken_back_or_missing() {
    // Asked of a line of the test's own in place of `/proc/cmdline`, by the
    // image's sh and tools, Debian's pinned (decision 0077): held where it
    // is the image's, failed where a later word takes one back, a quoted one
    // and one spelt with `-` for `_` among them, and where one is not there
    // -- each named; and where the line cannot be read.
    let expectations = claims("");
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "hardening:kernel/command_line")
        .expect("claimed");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command's answer");
    };
    let directory = tempfile::Builder::new()
        .prefix("atomos-cmdline-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let file = directory.path().join("cmdline");
    let line = kernel_command_line(PtraceScope::Administrators);
    let image = format!(
        "atomos.upper_size=50% {} roothash=00 systemd.gpt_auto=0\n",
        line.join(" ")
    );
    let asked = |line: &str| {
        std::fs::write(&file, line).expect("written");
        let out = atomos_testkit::run::pinned(&argv[0])
            .args(&argv[1..3])
            .arg(&file)
            .args(&argv[4..])
            .output()
            .expect("sh runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    let (held, said) = asked(&image);
    assert!(held, "the image's own line: {said}");
    let (held, said) = asked(&format!("console=ttyS0 {image}"));
    assert!(held, "a word of another name changes none: {said}");
    let (held, said) = asked(&format!("{} init_on_free=0", image.trim_end()));
    assert!(
        !held && said == "init_on_free: init_on_free=0, where the image says init_on_free=1\n",
        "{said}"
    );
    // A name the kernel reads as the same, `-` for `_`: taken back, and
    // held where it says the image's.
    let (held, said) = asked(&format!("{} init-on-free=0", image.trim_end()));
    assert!(
        !held && said == "init_on_free: init_on_free=0, where the image says init_on_free=1\n",
        "{said}"
    );
    let (held, said) = asked(&image.replace("slab_nomerge ", "slab-nomerge "));
    assert!(held, "the same word, spelt with a hyphen: {said}");
    let (held, said) = asked(&format!("{} \"iommu.strict=0\"", image.trim_end()));
    assert!(
        !held && said.starts_with("iommu.strict: iommu.strict=0,"),
        "{said}"
    );
    let (held, said) = asked(&image.replace("slab_nomerge ", ""));
    assert!(
        !held && said == "slab_nomerge: not on the line, where the image says slab_nomerge\n",
        "{said}"
    );
    let (held, said) = asked("\u{ac4e}\u{8108}");
    assert!(!held, "{said}");
    assert_eq!(said.lines().count(), line.len(), "{said}");
    std::fs::remove_file(&file).expect("removed");
    let out = atomos_testkit::run::pinned(&argv[0])
        .args(&argv[1..3])
        .arg(&file)
        .args(&argv[4..])
        .output()
        .expect("sh runs");
    assert_eq!(out.status.code(), Some(2), "a line that cannot be read");
}

#[test]
#[ignore = "an oracle: needs the pinned sh and find, and the mechanism stage runs it"]
fn the_no_snakeoil_claim_fails_where_any_of_the_pair_is() {
    // Asked of a tree of the test's own, by the image's sh and find,
    // Debian's pinned (decision 0077): held with none of it, and failed by
    // each part alone -- the key, the certificate, a link by its hash to the
    // certificate's name or its whole path, and a link left dangling where
    // the certificate was -- naming what it found.
    let claim = no_snakeoil();
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command's answer");
    };
    let directory = tempfile::Builder::new()
        .prefix("atomos-snakeoil-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = directory.path();
    let asked = || {
        let out = atomos_testkit::run::pinned(&argv[0])
            .args(&argv[1..4])
            .arg(root)
            .output()
            .expect("sh runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    let (held, said) = asked();
    assert!(held, "no /etc/ssl at all: {said}");
    let (private, certs) = (root.join("etc/ssl/private"), root.join("etc/ssl/certs"));
    std::fs::create_dir_all(&private).expect("a directory");
    std::fs::create_dir_all(&certs).expect("a directory");
    std::fs::write(certs.join("ca-certificates.crt"), "the bundle").expect("written");
    std::os::unix::fs::symlink("ca-certificates.crt", certs.join("4042bcee.0")).expect("linked");
    let (held, said) = asked();
    assert!(held, "the bundle and a link to it are no snakeoil: {said}");
    let key = private.join("ssl-cert-snakeoil.key");
    let certificate = certs.join("ssl-cert-snakeoil.pem");
    std::fs::write(&key, "key").expect("written");
    let (held, said) = asked();
    assert!(
        !held && said.contains("ssl-cert-snakeoil.key"),
        "the key: {said}"
    );
    std::fs::remove_file(&key).expect("removed");
    std::fs::write(&certificate, "pem").expect("written");
    let (held, said) = asked();
    assert!(
        !held && said.contains("ssl-cert-snakeoil.pem"),
        "the certificate: {said}"
    );
    std::fs::remove_file(&certificate).expect("removed");
    std::os::unix::fs::symlink("/nowhere", &certificate).expect("linked");
    let (held, said) = asked();
    assert!(!held, "a dangling link where the certificate was: {said}");
    std::fs::remove_file(&certificate).expect("removed");
    for target in [
        "ssl-cert-snakeoil.pem",
        "/etc/ssl/certs/ssl-cert-snakeoil.pem",
    ] {
        let link = certs.join("0a1b2c3d.0");
        std::os::unix::fs::symlink(target, &link).expect("linked");
        let (held, said) = asked();
        assert!(
            !held && said.contains("0a1b2c3d.0"),
            "a link to {target}: {said}"
        );
        std::fs::remove_file(&link).expect("removed");
    }
    let (held, said) = asked();
    assert!(held, "all of it gone again: {said}");

    // A directory that cannot be searched is not one seen to hold nothing:
    // failed, saying so -- where the test is not root, whom no mode stops.
    std::fs::set_permissions(&certs, std::os::unix::fs::PermissionsExt::from_mode(0o000))
        .expect("locked");
    if std::fs::read_dir(&certs).is_err() {
        let (held, said) = asked();
        assert!(
            !held && said.contains("could not be searched"),
            "a directory it could not search: {said}"
        );
    }
    std::fs::set_permissions(&certs, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .expect("opened");

    // An /etc/ssl without certificates at all has no link to look for.
    std::fs::remove_dir_all(&certs).expect("removed");
    let (held, said) = asked();
    assert!(held, "no certs directory: {said}");
}

#[test]
fn a_periodic_package_job_is_claimed_disabled_or_gone_with_the_tooling() {
    // Q-402: apt's and dpkg's timers go with the package tooling, and
    // systemd then knows no such unit; where the image keeps its tooling,
    // the timer is disabled. Broken where it is there and where it is not.
    let expectations = claims("");
    for unit in [
        "apt-daily.timer",
        "apt-daily-upgrade.timer",
        "dpkg-db-backup.timer",
    ] {
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == format!("hardening:not_periodic/{unit}"))
            .unwrap_or_else(|| panic!("{unit} is claimed"));
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("a yes or no: {:?}", claim.check);
        };
        assert_eq!(
            argv[2],
            format!(
                "test \"$(systemctl show -P LoadState '{unit}')\" = not-found || test \
                 \"$(systemctl is-enabled '{unit}')\" = disabled"
            )
        );
        let (breaks, mends, outcome) = crate::common::claims::commands(&claim.breaker);
        assert_eq!(outcome, Outcome::Otherwise);
        assert!(
            breaks.starts_with(&format!(
                "{{ test \"$(systemctl show -P LoadState '{unit}')\" != not-found || printf"
            )),
            "{breaks}"
        );
        assert!(
            breaks.ends_with(&format!("systemctl enable --quiet '{unit}'")),
            "{breaks}"
        );
        // Where the package left none, a timer of its own: daily, and
        // wanted by the timers' target, so that enabling it links it.
        assert!(
            breaks.contains(&format!(
                "printf '%s\\n' '[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target' > \
                 '/etc/systemd/system/{unit}'; }}"
            )),
            "{breaks}"
        );
        assert_eq!(
            mends,
            &format!(
                "systemctl disable --quiet '{unit}' && rm -f '/etc/systemd/system/{unit}' && \
                 systemctl daemon-reload"
            )
        );
    }
}

/// The claim that every unit of root's written for the machine runs in a
/// PID namespace of its own.
fn root_in_its_own_pids() -> atomos_config::expectations::Expectation {
    claims("")
        .into_iter()
        .find(|expectation| expectation.id == "hardening:root_in_its_own_pids")
        .expect("every image claims it")
}

/// What the claim says of a machine whose `/etc/systemd/system` holds these
/// units, each with what systemd says of its user, whether it is a user of
/// the moment and whether it has a PID namespace of its own, and these lines
/// beside: whether it holds, and what it said.
fn pids_against(units: &[(&str, &str, &str, &str, &str)]) -> (bool, String) {
    use std::fmt::Write as _;
    let Check::CommandSucceeds { argv } = root_in_its_own_pids().check else {
        panic!("a script");
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-own-pids-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let at = temporary.path();
    let written = at.join("units");
    std::fs::create_dir(&written).expect("made");
    let mut fake = String::from("#!/bin/sh\ncase \"$3 $4\" in\n");
    for (unit, user, dynamic, pids, lines) in units {
        std::fs::write(written.join(unit), format!("[Service]\n{lines}")).expect("written");
        for (property, value) in [
            ("User", user),
            ("DynamicUser", dynamic),
            ("PrivatePIDs", pids),
        ] {
            let _ = writeln!(fake, "  '{property} {unit}') echo '{value}' ;;");
        }
    }
    fake.push_str("  *) echo \"unasked: $*\" >&2; exit 2 ;;\nesac\n");
    atomos_testkit::executable::write(at.join("systemctl"), fake, 0o755);
    // A link -- an alias, or a unit masked -- is no unit of its own: never
    // asked of, which this `systemctl` would refuse.
    std::os::unix::fs::symlink("/dev/null", written.join("masked.service")).expect("linked");
    // Nor is a template, whose instances only systemd names.
    std::fs::write(written.join("worker@.service"), "[Service]\n").expect("written");
    let script = argv[2].replace("/etc/systemd/system/", &format!("{}/", written.display()));
    let out = atomos_testkit::run::command(&argv[0])
        .args([&argv[1], &script])
        .env(
            "PATH",
            format!(
                "{}:{}",
                at.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .output()
        .expect("sh runs");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn every_unit_of_roots_written_for_the_machine_is_claimed_in_a_pid_namespace_of_its_own() {
    let claim = root_in_its_own_pids();
    assert!(matches!(
        claim.level,
        atomos_config::expectations::Level::Three
    ));
    let (breaks, mends, outcome) = crate::common::claims::commands(&claim.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert!(
        breaks.starts_with(
            "printf '%s\\n' '[Service]\nType=oneshot\nExecStart=/bin/true' > \
             '/etc/systemd/system/atomos-broken-pids.service'"
        ),
        "{breaks}"
    );
    assert_eq!(
        mends,
        "rm -f '/etc/systemd/system/atomos-broken-pids.service' && systemctl daemon-reload"
    );
    // Root in its own, root that says why it needs the machine's, a user of
    // the moment, an account of its own: it holds.
    let fine = [
        ("import.service", "root", "no", "yes", ""),
        ("pools.service", "", "no", "yes", ""),
        (
            "atomos-keyring.service",
            "",
            "no",
            "no",
            "X-AtomosMachinePIDs=it reads who asks it from /proc\n",
        ),
        ("site.service", "", "yes", "no", ""),
        ("web.service", "www-data", "no", "no", ""),
    ];
    assert_eq!(pids_against(&fine), (true, String::new()));
    // Root in the machine's, by name, by number or by no name; and a
    // declaration that says nothing is none: each named.
    let mut shared = fine.to_vec();
    shared.extend([
        ("a.service", "", "no", "no", ""),
        ("b.service", "root", "no", "no", "X-AtomosMachinePIDs=\n"),
        ("c.service", "0", "no", "no", ""),
    ]);
    assert_eq!(
        pids_against(&shared),
        (
            false,
            "root in the machine's PID namespace: a.service b.service c.service\n".to_owned()
        )
    );
}

/// What the claim that every stop reaches its service says of a machine
/// whose systemd knows these units -- each a unit, whether systemd lists it
/// loaded (else installed alone), its `PrivatePIDs`, its `KillSignal` as
/// systemd says it, and what `systemctl cat` shows of it -- and lists the
/// template `worker@.service` installed, which no unit of its own: whether
/// it holds, and what it said.
fn stops_against(units: &[(&str, bool, &str, &str, &str)]) -> (bool, String) {
    use std::fmt::Write as _;
    let mut fake = String::from("#!/bin/sh\ncase \"$1\" in\n  list-units) cat <<'EOF'\n");
    for (unit, ..) in units.iter().filter(|(_, loaded, ..)| *loaded) {
        let _ = writeln!(fake, "{unit} loaded active exited {unit}");
    }
    fake.push_str("EOF\n  ;;\n  list-unit-files) cat <<'EOF'\nworker@.service static -\n");
    for (unit, ..) in units.iter().filter(|(_, loaded, ..)| !*loaded) {
        let _ = writeln!(fake, "{unit} static -");
    }
    fake.push_str("EOF\n  ;;\n  *) case \"$*\" in\n");
    for (unit, _, pids, signal, shown) in units {
        let _ = writeln!(fake, "    'show -P PrivatePIDs {unit}') echo '{pids}' ;;");
        let _ = writeln!(fake, "    'show -P KillSignal {unit}') echo '{signal}' ;;");
        let _ = writeln!(fake, "    'cat {unit}') printf '%s' '{shown}' ;;");
    }
    fake.push_str("    *) echo \"unasked: $*\" >&2; exit 2 ;;\n  esac ;;\nesac\n");
    script_against(
        "",
        "hardening:stops_reach_their_services",
        &[("systemctl", fake)],
        None,
    )
}

/// Requirement: REQ-PERM-265 on the running machine -- no unit whose
/// commands each run the first process of a PID namespace of its own is
/// stopped by a signal that never reaches them (measurement 0358).
/// Technique: decision table over the namespace (its own, the machine's),
/// the signal systemd says (9, 15), the declaration (said, empty, blank)
/// and how systemd knows the unit (loaded, installed alone, both, a
/// template). Oracle: `pid_namespaces(7)`, and systemd's `KillSignal`
/// property, a number.
#[test]
fn every_service_unit_systemd_knows_is_claimed_stopped_by_a_signal_that_reaches_it() {
    let claim = claims("")
        .into_iter()
        .find(|expectation| expectation.id == "hardening:stops_reach_their_services")
        .expect("every image claims it");
    assert!(matches!(
        claim.level,
        atomos_config::expectations::Level::Three
    ));
    let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
        panic!("broken by commands: {:?}", claim.breaker);
    };
    assert_eq!(
        breaks,
        "printf '[Service]\\nType=oneshot\\nExecStart=/bin/true\\nPrivatePIDs=yes\\n' > \
         /etc/systemd/system/atomos-broken-stop.service && systemctl daemon-reload"
    );
    assert_eq!(
        mends,
        "rm -f /etc/systemd/system/atomos-broken-stop.service && systemctl daemon-reload"
    );
    // Its own and SIGKILL, loaded or installed alone, an instance among
    // them; the machine's and SIGTERM; its own, SIGTERM and why: it holds.
    let fine = [
        ("floor.service", true, "yes", "9", "[Service]\n"),
        ("pools.service", false, "yes", "9", "[Service]\n"),
        ("worker@one.service", true, "yes", "9", "[Service]\n"),
        ("nginx.service", true, "no", "15", "[Service]\n"),
        (
            "kiosk.service",
            true,
            "yes",
            "15",
            "[Service]\nX-AtomosStopAnswered=its program ends at SIGTERM\n",
        ),
    ];
    assert_eq!(stops_against(&fine), (true, String::new()));
    // Its own and SIGTERM, without a word, with an empty one, with a blank
    // one -- the last known twice, named once.
    let mut held = fine.to_vec();
    held.extend([
        ("a.service", true, "yes", "15", "[Service]\n"),
        (
            "b.service",
            false,
            "yes",
            "15",
            "[Service]\nX-AtomosStopAnswered=\n",
        ),
        (
            "c.service",
            true,
            "yes",
            "15",
            "[Service]\nX-AtomosStopAnswered=   \n",
        ),
        (
            "c.service",
            false,
            "yes",
            "15",
            "[Service]\nX-AtomosStopAnswered=   \n",
        ),
    ]);
    assert_eq!(
        stops_against(&held),
        (
            false,
            "stopped by a signal its PID namespace drops: a.service c.service b.service\n"
                .to_owned()
        )
    );
}

/// Runs the claim `id` of a machine of `source`, a script, with `fakes` --
/// each a program's name and its text -- before everything else on `PATH`
/// and `argument` in place of its first argument where it has one: whether
/// it passed, and what it said.
fn script_against(
    source: &str,
    id: &str,
    fakes: &[(&str, String)],
    argument: Option<&std::path::Path>,
) -> (bool, String) {
    let claims = claims(source);
    let claim = super::common::claims::claim(&claims, id);
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a script: {:?}", claim.check);
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-script-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    for (name, text) in fakes {
        atomos_testkit::executable::write(temporary.path().join(name), text, 0o755);
    }
    let mut command = atomos_testkit::run::command(&argv[0]);
    // The test daemon, where a test image has it, is a program of `fakes`.
    command.args(
        argv[1..3]
            .iter()
            .map(|word| word.replace(atomos_config::expectations::reading::TESTD, "atomos-testd")),
    );
    if let Some(argument) = argument {
        command
            .arg(argument)
            .args(argv.get(4..).unwrap_or_default());
    }
    let out = command
        .env(
            "PATH",
            format!(
                "{}:{}",
                temporary.path().display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .output()
        .expect("sh runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// A `systemctl` that lists `running` -- each a unit and its process's
/// `AppArmor` label, none where the label is empty -- as running, each in a
/// control group of its own under `groups` holding one process; and a
/// `cat` and a `readlink` that answer for each process as the kernel
/// would: its label, and its program, named after its unit. The process of
/// `veiled.service` is one whose program cannot be read: PID 1, there,
/// and no `readlink` answer for it. `groupless` are listed too, each with
/// no control group, and whether `systemctl is-active` says it still runs.
fn processes_saying(
    groups: &std::path::Path,
    running: &[(&str, &str)],
    groupless: &[(&str, bool)],
) -> Vec<(&'static str, String)> {
    use std::fmt::Write as _;
    let mut systemctl = String::from("#!/bin/sh\ncase \"$1 $3 $4\" in\n");
    let mut listed = String::new();
    let mut cat = String::from("#!/bin/sh\ncase \"$1\" in\n");
    let mut readlink = String::from("#!/bin/sh\ncase \"$1\" in\n");
    for (at, (unit, label)) in running.iter().enumerate() {
        let _ = writeln!(listed, "{unit} loaded active running something");
        // The test's own daemon in the test's slice, as systemd places it.
        let group = if *unit == "atomos-testd.service" {
            groups.join(format!(
                "atomos.slice/{}/{unit}",
                atomos_test_world::TEST_SLICE
            ))
        } else {
            groups.join(format!("unit{at}"))
        };
        std::fs::create_dir_all(&group).expect("a control group");
        let pid = if *unit == "veiled.service" {
            1
        } else {
            900_000 + at
        };
        std::fs::write(group.join("cgroup.procs"), format!("{pid}\n")).expect("its process");
        let _ = writeln!(
            systemctl,
            "  'show --value {unit}') echo '{}' ;;",
            group
                .strip_prefix(groups)
                .map(|inside| format!("/{}", inside.display()))
                .expect("under the groups")
        );
        if pid != 1 {
            let _ = writeln!(readlink, "  /proc/{pid}/exe) echo /usr/sbin/{unit} ;;");
        }
        if !label.is_empty() {
            let _ = writeln!(
                cat,
                "  /proc/{pid}/attr/apparmor/current) echo '{label}' ;;"
            );
        }
    }
    for (unit, active) in groupless {
        let _ = writeln!(listed, "{unit} loaded active running something");
        let _ = writeln!(systemctl, "  'show --value {unit}') ;;");
        let _ = writeln!(
            systemctl,
            "  'is-active {unit} ') exit {} ;;",
            if *active { 0 } else { 3 }
        );
    }
    let _ = writeln!(systemctl, "  'list-units '*) printf '{listed}' ;;");
    systemctl.push_str("esac\n");
    cat.push_str("  /proc/*) exit 1 ;;\n  *) exec /bin/cat \"$@\" ;;\nesac\n");
    readlink.push_str("  *) exit 1 ;;\nesac\n");
    vec![
        ("systemctl", systemctl),
        ("cat", cat),
        ("readlink", readlink),
    ]
}

/// Verifies: STD-SEC-38 (the server half). Technique: partition -- a
/// process under an enforcing profile, one unconfined of a unit the
/// debt row knows, one in complain mode of a unit nobody knows, one with
/// no `AppArmor` label at all. Oracle: the kernel's label format
/// (`attr/apparmor/current`, `<profile> (enforce)`) and the debt row's
/// definition (`UNPROFILED`).
#[test]
fn a_server_s_every_process_is_claimed_under_an_enforcing_profile_or_its_debt_row() {
    let id = "hardening:apparmor/every_process_profiled";
    let groups = tempfile::Builder::new()
        .prefix("atomos-groups-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory for the control groups");
    let groups = groups.path();
    let fakes = processes_saying(
        groups,
        &[
            ("chrony.service", "chronyd (enforce)"),
            ("ssh.service", "unconfined"),
            ("atomos-testd.service", "unconfined"),
        ],
        // Stopped between being listed and being asked.
        &[("ended.service", false)],
    );
    let (passed, said) = script_against("", id, &fakes, Some(groups));
    assert!(passed, "{said}");
    assert!(
        said.contains("each a debt row of UNPROFILED (M4.9): ssh.service:/usr/sbin/ssh.service"),
        "the process let through is said: {said}"
    );
    assert!(!said.contains("chrony"), "{said}");
    assert!(!said.contains("atomos-testd"), "the test's own: {said}");
    assert!(!said.contains("ended"), "a unit that stopped: {said}");
    let fakes = processes_saying(
        groups,
        &[
            ("rogue.service", "rogue (complain)"),
            ("bare.service", ""),
            ("veiled.service", ""),
        ],
        &[("lost.service", true)],
    );
    let (passed, said) = script_against("", id, &fakes, Some(groups));
    assert!(!passed, "{said}");
    for named in [
        "rogue.service:/usr/sbin/rogue.service(rogue (complain))",
        "bare.service:/usr/sbin/bare.service(no AppArmor label)",
        "veiled.service:(unreadable)(no AppArmor label)",
        "lost.service(no control group)",
    ] {
        assert!(said.contains(named), "{named} is not said: {said}");
    }
    // A machine whose units cannot be listed is not seen to be confined.
    let silent = [("systemctl", "#!/bin/sh\nexit 1\n".to_owned())];
    let (passed, said) = script_against("", id, &silent, Some(groups));
    assert!(!passed, "{said}");
    // A desktop's image is not asked: its half waits for its question.
    assert!(
        !claims(
            "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
             users: [ada]\n"
        )
        .iter()
        .any(|claim| claim.id == id)
    );
}

/// Verifies: STD-SEC-38 (any denial fails the test), M4.97, M4.283. Technique:
/// partition -- an image without a desktop, one with. Oracle: the claim is
/// the test daemon's own reading of the kernel's records
/// (`Check::NothingRefused`), whose answers atomos-testd's tests hold to
/// the kernel's audit format.
#[test]
fn every_image_asks_the_daemon_whether_any_enforcer_refused_anything() {
    let id = "hardening:nothing_refused";
    for desktop in [
        "",
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n",
    ] {
        let claim = claims(desktop)
            .into_iter()
            .find(|claim| claim.id == id)
            .expect("every image makes the claim");
        assert_eq!(claim.check, Check::NothingRefused, "{desktop}");
    }
}

#[test]
fn every_machine_holds_the_graphics_cards_to_no_person() {
    // Decision 0293, rule 1: udev's rule laid whole on every machine, and
    // broken by the file changed.
    let expectations = claims("");
    let claim = claim(
        &expectations,
        "hardening:graphics_device/cards_for_no_person",
    );
    assert_eq!(
        claim.check,
        Check::FileEquals {
            path: GRAPHICS_DEVICE_RULES.to_owned(),
            content: graphics_device_rules().trim().to_owned(),
        }
    );
    assert_eq!(claim.breaker, Breaker::OfItsKind);
    assert_eq!(claim.level, Level::Two);
    assert_eq!(
        GRAPHICS_DEVICE_RULES,
        "/etc/udev/rules.d/72-atomos-graphics-device.rules"
    );
    assert!(
        graphics_device_rules()
            .lines()
            .any(|line| line == r#"SUBSYSTEM=="drm", KERNEL=="card[0-9]*", TAG-="uaccess""#),
        "{}",
        graphics_device_rules()
    );
}

/// Verifies: REQ-IMAGE-353. Technique: partition. Oracle: specification.
#[test]
fn every_machine_lets_an_nvidia_card_no_driver_takes_sleep() {
    // Decision 0407: udev's rule laid whole on every machine, matching the
    // display functions of NVIDIA's vendor as they are added -- never as a
    // driver binds one, which none does -- the card the firmware booted on
    // excepted, and broken by the file changed.
    let expectations = claims("");
    let claim = claim(
        &expectations,
        "hardening:graphics_device/nvidia_left_to_sleep",
    );
    assert_eq!(
        claim.check,
        Check::FileEquals {
            path: UNDRIVEN_GRAPHICS_RULES.to_owned(),
            content: undriven_graphics_rules().trim().to_owned(),
        }
    );
    assert_eq!(claim.breaker, Breaker::OfItsKind);
    assert_eq!(claim.level, Level::Two);
    let written = undriven_graphics_rules();
    let rules: Vec<&str> = written
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(
        rules,
        [
            r#"ACTION=="add", SUBSYSTEM=="pci", ATTR{vendor}=="0x10de", ATTR{class}=="0x0300*", ATTR{boot_vga}=="0", ATTR{power/control}="auto""#,
            r#"ACTION=="add", SUBSYSTEM=="pci", ATTR{vendor}=="0x10de", ATTR{class}=="0x03*", ATTR{class}!="0x0300*", ATTR{power/control}="auto""#
        ]
    );
}

// --- what the machine takes from outside its image (decision 0337) ---------

/// What `systemctl show --property=ImportCredential --property=LoadState`
/// of systemd 257.13 says of a unit loaded with no credential to import --
/// the answer each `hardening:credentials_refused/` claim asks for.
const SAID_OF_A_UNIT_CLOSED: &str = "ImportCredential=\nLoadState=loaded\n";

/// Requirement: decision 0337 -- a claim that a unit imports no credential
/// holds of a unit systemd loaded alone. Technique: equivalence classes of
/// systemd's answers, as systemd 257.13 gives them (read on Debian 13 for
/// `getty@tty1.service`, `systemd-journald.service` and a name no unit has).
/// Oracle: the claims' needle is in the answer for a loaded unit importing
/// nothing, and in none of the others -- an unknown name, which systemd
/// answers `ImportCredential=` of too, among them.
#[test]
fn a_unit_imports_nothing_only_where_systemd_loaded_it_and_imports_nothing() {
    let needle = claims("")
        .into_iter()
        .find(|expectation| expectation.id.starts_with("hardening:credentials_refused/"))
        .map(|expectation| match expectation.check {
            Check::CommandOutputContains { needle, .. } => needle,
            other => panic!("{other:?}"),
        })
        .expect("a claim of a unit's credentials");
    assert!(SAID_OF_A_UNIT_CLOSED.contains(&needle));
    for answer in [
        // A name no unit has, mistyped or gone from its package.
        "ImportCredential=\nLoadState=not-found\n",
        // A unit importing, as Debian ships it.
        "ImportCredential=\"journal.*\"\nLoadState=loaded\n",
        "ImportCredential=\"tty.virtual.tty1.agetty.*\" \"tty.virtual.tty1.login.*\" \
         \"agetty.*\" \"login.*\" \"shell.*\"\nLoadState=loaded\n",
        // The breaker's glob.
        "ImportCredential=\"atomos.broken.*\"\nLoadState=loaded\n",
    ] {
        assert!(!answer.contains(&needle), "{answer}");
    }
}

/// Requirement: decision 0337 -- its lists, read at one systemd version, are
/// read again at the next (standards as hard checks): each claim asks a
/// name, and a unit that comes with a newer systemd and imports credentials,
/// or a mitigation that systemd 261 makes needless, would hold green.
/// Technique: a version pin against the program behaviour catalogue, which
/// conformance holds to the archive the image is built from. Oracle: every
/// row of Debian's `systemd` and `udev` in the catalogue is of
/// [`SYSTEMD_READ_AT`], and there are such rows.
#[test]
fn the_ways_in_from_outside_were_read_at_the_systemd_the_image_takes() {
    use atomos_config::expectations::SYSTEMD_READ_AT;
    let catalogue = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("data/program-behaviour.tab"),
    )
    .expect("the program behaviour catalogue");
    let versions: std::collections::BTreeSet<&str> = catalogue
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let package = fields.next()?;
            let version = fields.next()?;
            ["systemd", "udev"].contains(&package).then_some(version)
        })
        .collect();
    assert_eq!(
        versions,
        std::collections::BTreeSet::from([SYSTEMD_READ_AT]),
        "the image takes another systemd than decision 0337's lists were read at: read \
         systemd's sources at it again -- every unit with ImportCredential= into \
         CREDENTIAL_IMPORTS, or into CREDENTIAL_IMPORTS_NOT_SHIPPED where dpkg leaves it out \
         of every image, every generator acting on a credential into MASKED_GENERATORS, \
         every Varlink socket of mode 0666 into VARLINK_FOR_ROOT -- and, from systemd 261 on \
         (GHSA-m8q3-73v4-wvg7, GHSA-3jgj-3phh-hx5j, GHSA-5rm9-cc37-35gq fixed), drop the \
         advisories' mitigations: debug-shell.service from MASKED_UNITS, VARLINK_FOR_ROOT, and \
         the blocklist's iSCSI category; then set SYSTEMD_READ_AT to the new version"
    );
}

#[test]
fn every_image_claims_each_way_in_from_outside_closed_and_a_breaker_for_each() {
    use atomos_config::expectations::{
        CREDENTIAL_IMPORTS, GENERATORS, MASKED_GENERATORS, MASKED_UNITS, VARLINK_FOR_ROOT, quoted,
    };
    let expectations = claims("");
    let find = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id}"))
    };
    for (generator, _) in MASKED_GENERATORS {
        let claim = find(&format!("hardening:generator_masked/{generator}"));
        assert_eq!(
            claim.check,
            Check::SymlinkTargetEndsWith {
                path: format!("{GENERATORS}/{generator}"),
                suffix: "/dev/null".to_owned(),
            }
        );
        assert_eq!(claim.breaker, Breaker::OfItsKind);
        assert_eq!(claim.level, Level::Two);
    }
    // The debug generator among them, whose credentials write any unit.
    assert!(
        MASKED_GENERATORS
            .iter()
            .any(|(generator, _)| *generator == "systemd-debug-generator")
    );
    for (unit, _) in MASKED_UNITS {
        let claim = find(&format!("hardening:unit_masked/{unit}"));
        assert_eq!(
            claim.check,
            Check::CommandOutputContains {
                argv: ["systemctl", "show", "--property=LoadState", unit]
                    .map(str::to_owned)
                    .to_vec(),
                needle: "LoadState=masked".to_owned(),
            }
        );
        assert_eq!(
            claim.breaker,
            Breaker::Commands {
                breaks: format!("systemctl unmask --quiet {}", quoted(unit)),
                mends: format!("systemctl mask --quiet {}", quoted(unit)),
                outcome: Outcome::Otherwise,
            }
        );
    }
    for import in CREDENTIAL_IMPORTS {
        let claim = find(&format!("hardening:credentials_refused/{}", import.unit));
        // systemd's answer for the unit it loaded: the property said, and
        // nothing after its `=`, and the unit loaded.
        assert_eq!(
            claim.check,
            Check::CommandOutputContains {
                argv: [
                    "systemctl",
                    "show",
                    "--property=ImportCredential",
                    "--property=LoadState",
                    "--",
                    import.unit,
                ]
                .map(str::to_owned)
                .to_vec(),
                needle: SAID_OF_A_UNIT_CLOSED.to_owned(),
            }
        );
        // Broken by a glob imported again, over the unit the claim asks.
        let (breaks, mends, outcome) = crate::common::claims::commands(&claim.breaker);
        assert_eq!(outcome, Outcome::Otherwise);
        assert!(
            breaks.contains(&format!("/run/systemd/system/{}.d", import.unit))
                && breaks.contains("ImportCredential=atomos.broken.*")
                && breaks.ends_with("systemctl daemon-reload"),
            "{breaks}"
        );
        assert!(
            mends.starts_with("rm ") && mends.ends_with("systemctl daemon-reload"),
            "{mends}"
        );
        // No template: systemd loads a unit asked by its name alone.
        assert!(!import.unit.contains('@'), "{}", import.unit);
        assert!(import.unit.ends_with(".service") && !import.takes.is_empty());
    }
    for socket in VARLINK_FOR_ROOT {
        let claim = find(&format!("hardening:varlink_for_root/{}", socket.unit));
        assert_eq!(
            claim.check,
            Check::FileMode {
                path: socket.path.to_owned(),
                bits: 0o600,
            }
        );
        assert_eq!(claim.breaker, Breaker::OfItsKind);
    }
}

/// Technique: every member of the set. Oracle: docs/boot/testd.md, "Its
/// stops", and the coordinator's ruling of 2026-12-29 (roadmap M0.605).
///
/// Every image claims each early unit of its packages' stopped with the
/// machine -- systemd's two sockets by the hardening, the console's two
/// units by the keyboard -- as the file its module lays, broken as such a
/// file is: its drop-in says `Conflicts=` and `Before=shutdown.target`.
#[test]
fn every_image_claims_the_early_units_of_its_packages_stopped_with_the_machine() {
    use atomos_config::expectations::{CONSOLE_STOPPED_WITH_THE_MACHINE, STOPPED_WITH_THE_MACHINE};
    let expectations = claims("");
    let find = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id}"))
    };
    let units = STOPPED_WITH_THE_MACHINE
        .iter()
        .map(|(unit, _)| ("hardening:stopped_with_the_machine/", *unit))
        .chain(
            CONSOLE_STOPPED_WITH_THE_MACHINE
                .iter()
                .map(|unit| ("system:keyboard/stopped_with_the_machine/", *unit)),
        );
    for (prefix, unit) in units {
        let claim = find(&format!("{prefix}{unit}"));
        assert_eq!(claim.level, Level::One, "{}", claim.id);
        assert_eq!(claim.breaker, Breaker::OfItsKind, "{}", claim.id);
        assert_eq!(
            claim.check,
            Check::FileContains {
                path: format!("/etc/systemd/system/{unit}.d/15-atomos-stopped.conf"),
                needle: "Conflicts=shutdown.target\nBefore=shutdown.target\n".to_owned(),
            },
            "{}",
            claim.id
        );
    }
}

/// Verifies: REQ-SEC-243. Technique: partition. Oracle: decision 0337,
/// its note of 2026-12-26.
///
/// networkd's two units, which would take `network.*` and which no image
/// carries, are claimed absent on every image: systemd finds no file of
/// either, broken by one added where it reads units first; and neither is
/// claimed closed beside it.
#[test]
fn every_image_claims_the_importers_it_does_not_carry_absent_with_a_breaker_each() {
    use atomos_config::expectations::{
        AbsentImporter, CREDENTIAL_IMPORTS, CREDENTIAL_IMPORTS_NOT_SHIPPED,
    };
    let expectations = claims("");
    let find = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id}"))
    };
    assert_eq!(
        CREDENTIAL_IMPORTS_NOT_SHIPPED
            .iter()
            .map(|importer| importer.unit)
            .collect::<Vec<_>>(),
        [
            "systemd-network-generator.service",
            "systemd-networkd.service"
        ]
    );
    for &AbsentImporter { unit, takes } in CREDENTIAL_IMPORTS_NOT_SHIPPED {
        // Each field what it names: a unit's name, and a credential's.
        assert!(unit.ends_with(".service") && !unit.contains(' '), "{unit}");
        assert!(takes.starts_with("network."), "{takes}");
        assert!(
            CREDENTIAL_IMPORTS.iter().all(|import| import.unit != unit),
            "{unit} is claimed both closed and absent"
        );
        let claim = find(&format!("hardening:importer_not_shipped/{unit}"));
        assert_eq!(
            claim.check,
            Check::CommandOutputContains {
                argv: ["systemctl", "show", "--property=LoadState", unit]
                    .map(str::to_owned)
                    .to_vec(),
                needle: "LoadState=not-found".to_owned(),
            }
        );
        assert_eq!(claim.level, Level::Two);
        let Breaker::Commands {
            breaks,
            mends,
            outcome: Outcome::Otherwise,
        } = &claim.breaker
        else {
            panic!("a breaker of commands: {:?}", claim.breaker);
        };
        assert!(
            breaks.contains(&format!("/etc/systemd/system/{unit}"))
                && breaks.contains("ImportCredential=network.*")
                && breaks.ends_with("systemctl daemon-reload"),
            "{breaks}"
        );
        assert!(
            mends.starts_with("rm ") && mends.ends_with("systemctl daemon-reload"),
            "{mends}"
        );
    }
}

// --- no text login on any console (D-20261226-1715) -------------------------

/// Requirement: REQ-LOGIN-169 -- no text login on any console, held on the
/// running machine. Technique: equivalence partitioning of what starts a
/// login on a console in systemd 257: logind's switch to a virtual
/// terminal, read from its file and from logind itself, and the getty
/// generator, by its mask. Oracle: logind.conf(5) -- `NAutoVTs=0` and
/// `ReserveVT=0` start none -- and systemd.generator(7), which runs no
/// generator masked by a link to `/dev/null`.
#[test]
fn every_image_claims_no_login_on_any_console_and_a_breaker_for_each() {
    use atomos_config::expectations::{
        CONSOLES_LOGIND, CONSOLES_LOGIND_SAYS, GENERATORS, MASKED_GENERATORS,
    };
    let asked = claims("");
    let file = claim(&asked, "hardening:consoles/logind-file");
    assert_eq!(
        file.check,
        Check::FileContains {
            path: CONSOLES_LOGIND.to_owned(),
            needle: "[Login]\nNAutoVTs=0\nReserveVT=0\n".to_owned(),
        }
    );
    assert_eq!(CONSOLES_LOGIND_SAYS, "[Login]\nNAutoVTs=0\nReserveVT=0\n");
    assert_eq!(file.breaker, Breaker::OfItsKind);
    let held = claim(&asked, "hardening:consoles/logind");
    let Check::CommandOutputContains { argv, needle } = &held.check else {
        panic!("{:?}", held.check);
    };
    assert_eq!(argv.last().map(String::as_str), Some("NAutoVTs"));
    assert_eq!(needle, "u 0");
    let Breaker::Commands {
        breaks,
        mends,
        outcome: Outcome::Otherwise,
    } = &held.breaker
    else {
        panic!("{:?}", held.breaker);
    };
    assert!(
        breaks.starts_with(&format!("mv {CONSOLES_LOGIND} "))
            && breaks.ends_with("systemctl reload systemd-logind")
            && mends.ends_with(&format!(
                " {CONSOLES_LOGIND} && systemctl reload systemd-logind"
            )),
        "{breaks} / {mends}"
    );
    assert_eq!(held.level, Level::Three);
    let generator = claim(&asked, "hardening:generator_masked/systemd-getty-generator");
    assert_eq!(
        generator.check,
        Check::SymlinkTargetEndsWith {
            path: format!("{GENERATORS}/systemd-getty-generator"),
            suffix: "/dev/null".to_owned(),
        }
    );
    assert!(
        MASKED_GENERATORS
            .iter()
            .any(|(generator, why)| *generator == "systemd-getty-generator"
                && why.contains("D-20261226-1715"))
    );
}

/// Requirement: REQ-BOOT-229, REQ-LOGIN-169 -- emergency and rescue mode
/// run atomos-init's message on the running machine, a drop-in laid at run
/// time read too. Technique: equivalence partitioning of the two modes.
/// Oracle: systemd 257's `systemctl show` (`systemctl-show.c`, an
/// `Exec*` property written `argv[]=` and the arguments joined by a space,
/// then ` ;`), and systemd.unit(5)'s drop-ins in the order of their names,
/// `/run`'s among them.
#[test]
fn every_image_claims_what_emergency_and_rescue_mode_run_and_a_breaker_for_each() {
    use atomos_config::expectations::{EMERGENCY_RUNS, RESCUE_RUNS};
    let asked = claims("");
    for (mode, runs) in [("emergency", EMERGENCY_RUNS), ("rescue", RESCUE_RUNS)] {
        let held = claim(&asked, &format!("hardening:consoles/{mode}"));
        assert_eq!(
            held.check,
            Check::CommandOutputContains {
                argv: [
                    "systemctl",
                    "show",
                    "--property=ExecStart",
                    &format!("{mode}.service")
                ]
                .map(str::to_owned)
                .to_vec(),
                needle: format!("argv[]=/usr/lib/atomos/atomos-init {mode} ;"),
            }
        );
        assert_eq!(runs, ["/usr/lib/atomos/atomos-init", mode]);
        assert_eq!(held.level, Level::Three);
        let Breaker::Commands { breaks, mends, .. } = &held.breaker else {
            panic!("{:?}", held.breaker);
        };
        // The breaker's drop-in sorts after the module's `30-atomos-message`
        // and runs systemd's own program again.
        let drop_in = format!("/run/systemd/system/{mode}.service.d/99-atomos-broken.conf");
        assert_eq!(
            *breaks,
            format!(
                "mkdir -p /run/systemd/system/{mode}.service.d && printf \
                 '[Service]\\nExecStart=\\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell \
                 {mode}\\n' > {drop_in} && systemctl daemon-reload"
            )
        );
        assert_eq!(*mends, format!("rm {drop_in} && systemctl daemon-reload"));
    }
}

/// Requirement: REQ-LOGIN-169 -- no image announces "Login Prompts" as it
/// starts: systemd knows no target of the logins on a console, since none
/// is there to reach it (D-20261226-1715; roadmap M4.235). Technique:
/// error guessing -- the one target of systemd 257's that only the logins
/// name. Oracle: systemctl(1)'s `LoadState=not-found` for a unit it has no
/// file of, and the breaker's target of that name in the directory systemd
/// reads first, written out by hand.
#[test]
fn every_image_claims_systemd_knows_no_target_of_logins_and_breaks_it_by_one() {
    use atomos_config::expectations::LOGIN_PROMPTS;
    assert_eq!(LOGIN_PROMPTS, "getty.target");
    let asked = claims("");
    let prompts = claim(&asked, "hardening:consoles/login-prompts");
    assert_eq!(
        prompts.check,
        Check::CommandOutputContains {
            argv: ["systemctl", "show", "--property=LoadState", "getty.target"]
                .map(str::to_owned)
                .to_vec(),
            needle: "LoadState=not-found".to_owned(),
        }
    );
    assert_eq!(prompts.level, Level::Two);
    let Breaker::Commands { breaks, mends, .. } = &prompts.breaker else {
        panic!("{:?}", prompts.breaker);
    };
    assert_eq!(
        breaks,
        "printf '%s\\n' '[Unit]\nDescription=Login Prompts' > \
         '/etc/systemd/system/getty.target' && systemctl daemon-reload"
    );
    assert_eq!(
        mends,
        "rm '/etc/systemd/system/getty.target' && systemctl daemon-reload"
    );
}

/// Requirement: REQ-LOGIN-169 -- the declared consoles name the units as
/// their writers name them. Technique: equivalence partitioning of the
/// declared set -- systemd's own, every image's, the holders of the
/// sessions' consoles and the keyring's agent, a module's. Oracle: the
/// keyring's program name and the sessions' units, the constants both
/// read.
#[test]
fn the_declared_consoles_name_their_units_and_what_each_carries() {
    use atomos_config::expectations::{
        CONSOLE_HOLDER_RUNS, CONSOLE_SESSIONS, CONSOLES, SERIAL_PASSWORD_AGENT,
    };
    // The sessions on a console are the kiosk's, the desktop's and the
    // login screen's compositor's alone, each of its kind.
    use atomos_config::expectations::{SessionKind, console_session};

    let agent = format!("{SERIAL_PASSWORD_AGENT}.service");
    // A session's holder is named after its session, as the unit builder
    // names it, and runs the init's holding of the console.
    let holders: Vec<String> = CONSOLE_SESSIONS
        .iter()
        .map(|session| session.unit.replace(".service", "-console.service"))
        .collect();
    let of_a_module: Vec<&str> = CONSOLES
        .iter()
        .filter(|console| !console.every_image)
        .map(|console| console.unit)
        .collect();
    let mut expected: Vec<&str> = holders.iter().map(String::as_str).collect();
    expected.push(agent.as_str());
    // And Setup's install program, which reads the machine's name typed out
    // at the console to erase what a disk holds (roadmap M8.50).
    expected.push("atomos-setup.service");
    assert_eq!(of_a_module, expected);
    for holder in &holders {
        let console = CONSOLES
            .iter()
            .find(|console| console.unit == holder.as_str())
            .unwrap_or_else(|| panic!("{holder} declared"));
        assert_eq!(console.runs, CONSOLE_HOLDER_RUNS, "{holder}");
    }
    for console in CONSOLES {
        assert!(
            console.unit.ends_with(".service") && !console.unit.contains('@'),
            "{console:?}"
        );
        assert!(console.carries.len() > 20, "{console:?}");
        // What it runs is a program and its words, none of them a getty
        // or a login.
        let program = console.runs.first().copied().unwrap_or_default();
        let program = program.trim_start_matches('-');
        let name = program.rsplit('/').next().unwrap_or(program);
        assert!(
            !name.is_empty() && !name.contains("getty") && name != "login",
            "{console:?}"
        );
    }
    let systemd_s: BTreeSet<&str> = CONSOLES
        .iter()
        .filter(|console| console.every_image)
        .map(|console| console.unit)
        .collect();
    assert_eq!(
        systemd_s,
        BTreeSet::from([
            "emergency.service",
            "rescue.service",
            "systemd-ask-password-console.service",
        ])
    );
    let kind = |unit: &str| console_session(unit).map(|session| session.kind);
    assert_eq!(
        kind(&format!("{}.service", atomos_config::schema::kiosk::UNIT)),
        Some(SessionKind::Kiosk)
    );
    assert_eq!(
        kind(atomos_config::expectations::GREETER_SESSION_UNIT),
        Some(SessionKind::Greeter)
    );
    assert_eq!(atomos_config::expectations::CONSOLE_SESSIONS.len(), 3);
}

#[test]
fn every_image_claims_that_no_unit_of_root_s_with_a_local_socket_reaches_the_manager() {
    // Requirement: decision 0327, the manager's sockets out of reach of
    // every unit of root's that may open a local socket, on every image.
    // Technique: the claim's shape, against an empty configuration, the
    // least an image is. Oracle: the decision -- asked from inside by the
    // daemon, broken by a unit of root's with a local socket and the
    // machine's /run, which the daemon asks as it asks any (its own tests).
    let claim = claims("")
        .into_iter()
        .find(|expectation| expectation.id == "hardening:manager_out_of_reach")
        .expect("every image claims it");
    assert!(matches!(
        claim.level,
        atomos_config::expectations::Level::Three
    ));
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command: {:?}", claim.check);
    };
    assert_eq!(
        argv,
        &["/usr/lib/atomos/atomos-testd", "manager-out-of-reach"]
    );
    let Breaker::Commands { breaks, mends, .. } = &claim.breaker else {
        panic!("broken by commands: {:?}", claim.breaker);
    };
    assert_eq!(
        breaks,
        "printf '[Service]\\nExecStart=/bin/sleep 600\\nRestrictAddressFamilies=AF_UNIX\\n' > \
         /etc/systemd/system/atomos-broken-manager.service && systemctl daemon-reload && \
         systemctl start atomos-broken-manager"
    );
    assert_eq!(
        mends,
        "systemctl stop atomos-broken-manager; rm -f \
         /etc/systemd/system/atomos-broken-manager.service && systemctl daemon-reload"
    );
}

/// Verifies: STD-SEC-38, STD-SEC-77, M4.9. Technique: partition -- a
/// machine with a pool, whose ARC's unit is enforced, and one without.
/// Oracle: specification (the coordinator's ruling of 2026-12-29 09:55:
/// "a claim on every image says every profile a unit names is loaded";
/// the breaker unloads it, the unit stops and its message names it).
///
/// Each enforced unit's profile is claimed loaded and enforcing, broken by
/// taking it away and stopping the unit -- never starting it while broken,
/// whose refusal the QEMU test provokes and holds itself -- and mended by
/// the one loader of the enforced profiles and the unit started again; and
/// the unit is claimed ordered after that loader, broken by a copy of the
/// unit without that order laid above the image's. The loader is held
/// under its ceiling, and a machine with no enforced unit claims none of
/// it.
#[test]
fn an_enforced_profile_is_claimed_loaded_and_its_unit_after_the_one_loader() {
    use atomos_config::expectations::{
        ENFORCED, PARSER_RUN_BY_THE_LOADER_ALONE, UNPROFILED, UnitHolding, enforced_on, holding,
    };
    let pooled = indoc! {"
        pools:
          - name: data
            disks: 2
            datasets:
              - name: srv
                path: /srv
    "};
    let expectations = claims(pooled);
    let enforced = claim(&expectations, "hardening:apparmor/enforced/atomos-zfs-arc");
    assert_eq!(
        enforced.check,
        Check::ProfileEnforced {
            profile: "atomos-zfs-arc".to_owned()
        }
    );
    assert_eq!(
        enforced.breaker,
        Breaker::Commands {
            breaks: "printf %s atomos-zfs-arc > /sys/kernel/security/apparmor/.remove && \
                     systemctl stop atomos-zfs-arc.service"
                .to_owned(),
            mends: "systemctl restart atomos-apparmor-profiles.service && systemctl \
                    reset-failed atomos-zfs-arc.service && systemctl restart \
                    atomos-zfs-arc.service"
                .to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    let ordered = claim(
        &expectations,
        "hardening:apparmor/loaded_before/atomos-zfs-arc.service",
    );
    assert_eq!(
        ordered.check,
        Check::CommandOutputContains {
            argv: [
                "systemctl",
                "show",
                "--property=After",
                "atomos-zfs-arc.service"
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "atomos-apparmor-profiles.service".to_owned(),
        }
    );
    let Breaker::Commands { breaks, mends, .. } = &ordered.breaker else {
        panic!("broken by commands: {:?}", ordered.breaker);
    };
    assert!(
        breaks.contains("grep -vx 'After=atomos-apparmor-profiles.service'")
            && breaks.ends_with("systemctl daemon-reload"),
        "{breaks}"
    );
    assert_eq!(
        mends,
        "rm /run/systemd/system.control/atomos-zfs-arc.service && systemctl daemon-reload"
    );
    for claim in [enforced, ordered] {
        assert_eq!(claim.level, Level::Two, "{}", claim.id);
        assert_eq!(claim.origin, Origin::defaulted("hardening"), "{}", claim.id);
    }
    let config =
        alone(pooled).unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    // Beside the holder of the way to sleep, as the machine provides
    // nothing and may sleep (decision 0400).
    assert_eq!(
        enforced_on(&config),
        ["atomos-resident.service", "atomos-zfs-arc.service"]
    );
    assert_eq!(
        holding(&config, "atomos-apparmor-profiles.service"),
        UnitHolding::Claimed
    );
    // No enforced unit is debt.
    for unit in ENFORCED {
        assert!(
            UNPROFILED.iter().all(|row| row.unit != *unit),
            "{unit} is enforced and a debt row"
        );
    }
    // Each debt row says what is loaded as it stands: the enforced units'
    // profiles, by the one loader (decisions-r42 R42-5); and the decision
    // in force, the owner's D-20261229-2247, which replaced his of
    // 2026-12-06 (the coordinator, 2026-12-30 22:21, B7).
    for row in UNPROFILED {
        assert!(
            row.reason
                .contains("loads one only for the units it enforces, by its one loader")
                && row.decision.starts_with("the owner, D-20261229-2247 ")
                && !row.decision.contains("2026-12-06"),
            "{}: {} / {}",
            row.unit,
            row.reason,
            row.decision
        );
    }
    // A machine without a pool that never sleeps runs no enforced unit,
    // and claims none.
    assert!(claims("sleep: never\n").iter().all(|claim| {
        !claim.id.starts_with("hardening:apparmor/enforced/")
            && !claim.id.starts_with("hardening:apparmor/loaded_before/")
            && claim.id != PARSER_RUN_BY_THE_LOADER_ALONE
    }),);
}

/// Verifies: M4.9, D-20261225-0413-3. Technique: partition -- an encrypted
/// pool whose key the vault keeps, beside the ARC's unit. Oracle:
/// specification (the coordinator's rulings of 2026-12-29).
///
/// Where the pool keeps the device vault, its two units and the barrier
/// before the pools (D-20261230-0038-3) are enforced as well as the ARC's,
/// each claimed ordered after the one loader of the four, which is held
/// under its ceiling; none is debt, as no enforced unit is
/// ([`an_enforced_profile_is_claimed_loaded_and_its_unit_after_the_one_loader`]).
#[test]
fn the_device_vault_s_two_units_are_enforced_each_after_the_one_loader() {
    use atomos_config::expectations::{UnitHolding, enforced_on, holding};
    let pooled = indoc! {"
        pools:
          - name: data
            disks: 2
            datasets:
              - name: srv
                path: /srv
    "};
    // An encrypted pool, whose key the vault keeps: a vault opened for
    // nothing is refused.
    let kept = format!(
        "vault:\n  unlock: passphrase\n{}",
        pooled.replace("disks: 2\n", "disks: 2\n    encrypted: true\n")
    );
    let config =
        alone(&kept).unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    assert_eq!(
        enforced_on(&config),
        [
            "atomos-device-vault-kept.service",
            "atomos-device-vault-record.service",
            "atomos-pcrphase-pools.service",
            "atomos-resident.service",
            "atomos-zfs-arc.service",
        ]
    );
    let expectations = claims(&kept);
    for profile in [
        "atomos-device-vault-kept",
        "atomos-device-vault-record",
        "atomos-pcrphase-pools",
    ] {
        claim(
            &expectations,
            &format!("hardening:apparmor/enforced/{profile}"),
        );
        let ordered = claim(
            &expectations,
            &format!("hardening:apparmor/loaded_before/{profile}.service"),
        );
        assert!(
            matches!(&ordered.check, Check::CommandOutputContains { needle, .. }
                if needle == "atomos-apparmor-profiles.service"),
            "{:?}",
            ordered.check
        );
    }
    assert_eq!(
        holding(&config, "atomos-apparmor-profiles.service"),
        UnitHolding::Claimed
    );
    // The barrier's run is never repeated by the breaker: a second
    // measurement would move PCR 11 past every phase signed after it, so
    // its profile alone is taken away and loaded again; the device vault's
    // units are stopped and started again.
    let breaker = |profile: &str| {
        let Breaker::Commands { breaks, mends, .. } = &claim(
            &expectations,
            &format!("hardening:apparmor/enforced/{profile}"),
        )
        .breaker
        else {
            panic!("broken by commands");
        };
        (breaks.clone(), mends.clone())
    };
    assert_eq!(
        breaker("atomos-pcrphase-pools"),
        (
            "printf %s atomos-pcrphase-pools > /sys/kernel/security/apparmor/.remove".to_owned(),
            "systemctl restart atomos-apparmor-profiles.service".to_owned()
        )
    );
    let (breaks, mends) = breaker("atomos-device-vault-kept");
    assert!(
        breaks.ends_with("systemctl stop atomos-device-vault-kept.service"),
        "{breaks}"
    );
    assert!(
        mends.ends_with("systemctl restart atomos-device-vault-kept.service"),
        "{mends}"
    );
}

/// Verifies: M4.9, decision 0400. Technique: partition -- hardware that
/// may sleep, and a virtual machine that may. Oracle: specification (the
/// coordinator's rule that a new unit brings its own profile, and no debt
/// row).
///
/// Where the way to sleep and back is held in memory, its holder is
/// enforced, claimed with its loader; a virtual machine holds no way, and
/// enforces nothing for it.
#[test]
fn the_holder_of_the_way_to_sleep_is_enforced_where_it_holds() {
    use atomos_config::expectations::{UnitHolding, enforced_on, holding};
    let sleeps = "sleep: allowed\n";
    let config =
        alone(sleeps).unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    assert_eq!(enforced_on(&config), ["atomos-resident.service"]);
    let expectations = claims(sleeps);
    claim(&expectations, "hardening:apparmor/enforced/atomos-resident");
    claim(
        &expectations,
        "hardening:apparmor/loaded_before/atomos-resident.service",
    );
    assert_eq!(
        holding(&config, "atomos-apparmor-profiles.service"),
        UnitHolding::Claimed
    );
    let virtual_machine = alone("sleep: allowed\ntarget: vm\n")
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    assert_eq!(enforced_on(&virtual_machine), Vec::<String>::new());
}

/// Verifies: STD-SEC-38, STD-SEC-77, M4.9. Technique: partition by the
/// subsystem that owns the links (decision 0338). Oracle: specification
/// (the coordinator's ruling of 2026-12-30: the atomos Network Manager,
/// which holds `CAP_NET_ADMIN` and reads what strangers send, gets its
/// profile enforced and no debt row).
///
/// Where the atomos Network Manager owns a router's links, its profile is
/// enforced -- claimed loaded and enforcing, the unit claimed after its
/// loader, the one loader held, the parser claimed run by it alone --
/// and it is no debt; where NetworkManager owns them, the same router
/// enforces the resolver's front of DNS over TLS alone, which it serves on
/// `lan` either way
/// ([`the_resolver_s_front_runs_under_its_profile_enforced_where_dns_over_tls_is_served`]).
#[test]
fn the_atomos_network_manager_runs_under_its_profile_enforced_where_it_owns_the_links() {
    use atomos_config::expectations::{
        PARSER_RUN_BY_THE_LOADER_ALONE, UnitHolding, enforced_on, holding, unprofiled_on,
    };
    use atomos_config::machine::{NETWORK_MANAGER_UNIT, Subsystem};
    use atomos_config::schema::dns::SERVED_UNIT;
    let previewed = a_router_serving_dns_over_tls(Subsystem::AtomosNetworkManager);
    assert_eq!(enforced_on(&previewed), [NETWORK_MANAGER_UNIT, SERVED_UNIT]);
    let expectations = atomos_config::expectations::derive(&previewed);
    let enforced = claim(
        &expectations,
        "hardening:apparmor/enforced/atomos-network-manager",
    );
    assert_eq!(
        enforced.check,
        Check::ProfileEnforced {
            profile: "atomos-network-manager".to_owned()
        }
    );
    let ordered = claim(
        &expectations,
        "hardening:apparmor/loaded_before/atomos-network-manager.service",
    );
    assert!(
        matches!(&ordered.check, Check::CommandOutputContains { needle, .. }
            if needle == "atomos-apparmor-profiles.service"),
        "{:?}",
        ordered.check
    );
    claim(&expectations, PARSER_RUN_BY_THE_LOADER_ALONE);
    assert_eq!(
        holding(&previewed, "atomos-apparmor-profiles.service"),
        UnitHolding::Claimed
    );
    assert!(
        unprofiled_on(&previewed).iter().all(|(pattern, _)| {
            !atomos_config::expectations::pattern_matches(pattern, NETWORK_MANAGER_UNIT)
        }),
        "{NETWORK_MANAGER_UNIT} is enforced and a debt row"
    );
    // NetworkManager owning the same router's links: its front alone is
    // enforced.
    let shipped = a_router_serving_dns_over_tls(Subsystem::NetworkManager);
    assert_eq!(enforced_on(&shipped), [SERVED_UNIT]);
}

/// A router whose links `subsystem` owns: it provides `lan` under the
/// project's domain, so that it serves its DNS there, over TLS as well
/// (Q-634), and the time, whose intermediate its front's certificate is
/// issued from (decision 0392 point 2, as amended 2027-01-01).
fn a_router_serving_dns_over_tls(
    subsystem: atomos_config::machine::Subsystem,
) -> atomos_config::schema::Config {
    let mut config = atomos_config::recommended::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
         vlan: 10\n  - name: wan\n    internet: exposed\n",
        "target: vm\nnetworks:\n  - network: lan\n    role: provider\n  - network: wan\n    \
         address: 198.51.100.20/24\n    gateway: 198.51.100.1\ndns:\n  upstream: \
         [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: hypervisor\n",
    )
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    config.subsystem = subsystem;
    config
}

/// Verifies: STD-SEC-38, STD-SEC-77, M4.9, Q-634. Technique: partition --
/// a router that serves DNS over TLS, and a machine that serves no
/// network. Oracle: specification (D-20270101-0213: a profile built
/// before 2027-01-01 stays, enforced, never a row of `UNPROFILED`).
///
/// Where a router serves DNS over TLS, its front's profile is enforced --
/// claimed loaded and enforcing, broken by taking the profile away and
/// stopping the unit and mended by the one loader and a start, the unit
/// claimed after that loader -- and the front is no debt; where the
/// machine serves no network, it runs no front and enforces none.
#[test]
fn the_resolver_s_front_runs_under_its_profile_enforced_where_dns_over_tls_is_served() {
    use atomos_config::expectations::{
        ENFORCED, PARSER_RUN_BY_THE_LOADER_ALONE, UNPROFILED, UnitHolding, enforced_on, holding,
        unprofiled_on,
    };
    use atomos_config::machine::Subsystem;
    use atomos_config::schema::dns::SERVED_UNIT;
    assert!(ENFORCED.contains(&SERVED_UNIT), "{ENFORCED:?}");
    assert!(
        UNPROFILED.iter().all(|row| row.unit != SERVED_UNIT),
        "{SERVED_UNIT} is enforced and a debt row"
    );
    let served = a_router_serving_dns_over_tls(Subsystem::NetworkManager);
    assert!(
        atomos_config::schema::dns::served_names(&served).is_some(),
        "the router serves DNS over TLS"
    );
    assert_eq!(enforced_on(&served), [SERVED_UNIT]);
    let expectations = atomos_config::expectations::derive(&served);
    let enforced = claim(
        &expectations,
        "hardening:apparmor/enforced/atomos-resolver-tls",
    );
    assert_eq!(
        enforced.check,
        Check::ProfileEnforced {
            profile: "atomos-resolver-tls".to_owned()
        }
    );
    assert_eq!(
        enforced.breaker,
        Breaker::Commands {
            breaks: "printf %s atomos-resolver-tls > /sys/kernel/security/apparmor/.remove && \
                     systemctl stop atomos-resolver-tls.service"
                .to_owned(),
            mends: "systemctl restart atomos-apparmor-profiles.service && systemctl \
                    reset-failed atomos-resolver-tls.service && systemctl restart \
                    atomos-resolver-tls.service"
                .to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    let ordered = claim(
        &expectations,
        "hardening:apparmor/loaded_before/atomos-resolver-tls.service",
    );
    assert!(
        matches!(&ordered.check, Check::CommandOutputContains { needle, .. }
            if needle == "atomos-apparmor-profiles.service"),
        "{:?}",
        ordered.check
    );
    for claim in [enforced, ordered] {
        assert_eq!(claim.level, Level::Two, "{}", claim.id);
        assert_eq!(claim.origin, Origin::defaulted("hardening"), "{}", claim.id);
    }
    claim(&expectations, PARSER_RUN_BY_THE_LOADER_ALONE);
    assert_eq!(
        holding(&served, "atomos-apparmor-profiles.service"),
        UnitHolding::Claimed
    );
    assert!(
        unprofiled_on(&served).iter().all(|(pattern, _)| {
            !atomos_config::expectations::pattern_matches(pattern, SERVED_UNIT)
        }),
        "{SERVED_UNIT} is enforced and a debt row"
    );
    // A machine that serves no network runs no front.
    let unserved =
        alone("").unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    assert!(atomos_config::schema::dns::served_names(&unserved).is_none());
    assert!(
        !enforced_on(&unserved)
            .iter()
            .any(|unit| unit == SERVED_UNIT)
    );
}

/// Verifies: M4.9, REQ-BOOT-226. Technique: partition -- a member of a
/// site's cluster, as the acceptance tests boot it. Oracle: specification
/// (the coordinator's notes of 2026-12-30 05:32 and 05:58).
///
/// The watch of a member's pods' tasks runs under its own profile,
/// enforced, claimed loaded and its unit after the one loader of every
/// enforced profile; it is no debt row, as no enforced unit is.
#[test]
fn the_watch_of_a_member_s_pods_tasks_is_enforced_and_claimed_with_its_loader() {
    use atomos_config::expectations::{
        UNPROFILED, UnitHolding, derive, enforced_on, holding, unprofiled_on,
    };
    let member = super::common::configurations()
        .into_iter()
        .map(|(_, config)| config)
        .find(|config| config.cluster.is_some())
        .expect("the acceptance tests' cluster");
    assert!(
        enforced_on(&member).contains(&"atomos-pod-tasks.service".to_owned()),
        "{:?}",
        enforced_on(&member)
    );
    let expectations = derive(&member);
    claim(
        &expectations,
        "hardening:apparmor/enforced/atomos-pod-tasks",
    );
    claim(
        &expectations,
        "hardening:apparmor/loaded_before/atomos-pod-tasks.service",
    );
    assert_eq!(
        holding(&member, "atomos-apparmor-profiles.service"),
        UnitHolding::Claimed
    );
    assert!(
        UNPROFILED
            .iter()
            .all(|row| row.unit != "atomos-pod-tasks.service")
    );
    assert!(
        unprofiled_on(&member)
            .iter()
            .all(|(pattern, _)| !pattern.contains("atomos-pod-tasks")),
        "{:?}",
        unprofiled_on(&member)
    );
}

/// Verifies: STD-SEC-38, STD-SEC-77, M4.9, M9.63. Technique: partition by
/// whether an administrator signs versions for the machine. Oracle:
/// specification (the coordinator's rulings of 2027-01-01: the updater's
/// wait for the moment a machine starts again gets its own profile in
/// `ENFORCED` and no debt row; its own start pulls the loader in, and its
/// claim starts the loader, never the wait).
///
/// Where an administrator signs versions for a machine, the restart's wait
/// is enforced and claimed in two parts: from its laid files, that it
/// names its profile without `-` and wants the one loader and starts after
/// it; and, once the claim started the loader, that the kernel holds its
/// profile in enforce mode -- each broken by what it names (the `-` added,
/// the `Wants=` taken, the profile in complain mode), and none starting,
/// stopping or restarting the wait. It is held under its ceiling by a
/// claim of its own, never claimed running, and it is no debt; where no
/// administrator signs versions, nothing is enforced.
#[test]
fn the_restart_s_wait_runs_under_its_profile_enforced_where_versions_are_signed() {
    use atomos_config::expectations::{
        PARSER_RUN_BY_THE_LOADER_ALONE, UnitHolding, enforced_on, holding, unprofiled_on,
    };
    use atomos_config::schema::update::RESTARTER;
    // A machine that never sleeps, so the resident's own enforced unit
    // stays out of what the wait's partition counts.
    let unsigned = alone("sleep: never\n")
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    assert_eq!(enforced_on(&unsigned), Vec::<String>::new());
    let mut signed = unsigned;
    signed.published = Some(atomos_config::schema::update::Published {
        project: "office".to_owned(),
        at: Location { line: 1, column: 1 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
    });
    assert_eq!(enforced_on(&signed), [RESTARTER]);
    let expectations = atomos_config::expectations::derive(&signed);
    // Each part's script, and the breaker that names what it takes away.
    let part = |id: &str, said: &[&str], breaks: &str| {
        let claimed = claim(&expectations, id);
        let Check::CommandSucceeds { argv } = &claimed.check else {
            panic!("{id} is asked by a script: {:?}", claimed.check);
        };
        let script = argv.join(" ");
        for line in said {
            assert!(script.contains(line), "{id}: {line}:\n{script}");
        }
        let Breaker::Commands {
            breaks: broken,
            mends,
            ..
        } = &claimed.breaker
        else {
            panic!("{id} is broken by commands");
        };
        assert!(broken.contains(breaks), "{id}: {broken}");
        // Neither asked nor broken nor mended by a start of the wait.
        for text in [&script, broken, mends] {
            for verb in ["start", "stop", "restart"] {
                let started = format!("systemctl {verb} {RESTARTER}");
                assert!(!text.contains(&started), "{id}: {text}");
            }
        }
        assert_eq!(claimed.level, Level::Two, "{id}");
    };
    part(
        &format!("hardening:apparmor/attached/{RESTARTER}"),
        &[
            "systemctl cat -- atomos-update-restart.service",
            "AppArmorProfile=",
        ],
        "AppArmorProfile=-atomos-update-restart",
    );
    part(
        &format!("hardening:apparmor/loaded_before/{RESTARTER}"),
        &[
            "--property=Wants",
            "--property=After",
            "atomos-apparmor-profiles.service",
        ],
        "grep -vx 'Wants=atomos-apparmor-profiles.service'",
    );
    part(
        "hardening:apparmor/enforced/atomos-update-restart",
        &[
            "systemctl start atomos-apparmor-profiles.service",
            "/sys/kernel/security/apparmor/profiles",
        ],
        "--complain",
    );
    claim(&expectations, PARSER_RUN_BY_THE_LOADER_ALONE);
    claim(&expectations, &format!("hardening:confined/{RESTARTER}"));
    let running = format!("hardening:running/{RESTARTER}");
    assert!(
        expectations
            .iter()
            .all(|expectation| expectation.id != running),
        "{running}"
    );
    for unit in [RESTARTER, "atomos-apparmor-profiles.service"] {
        assert_eq!(holding(&signed, unit), UnitHolding::Claimed, "{unit}");
    }
    assert!(
        unprofiled_on(&signed).iter().all(|(pattern, _)| {
            !atomos_config::expectations::pattern_matches(pattern, RESTARTER)
        }),
        "{RESTARTER} is enforced and a debt row"
    );
}

/// The parser run by the one loader alone (the coordinator's ruling of
/// 2026-12-29, its third condition, and of 2026-12-30 on simpler-r31 E2):
/// on a machine with an enforced unit, every directory systemd reads units
/// from is read, the loader's own file alone passing; broken by a unit of
/// root's that runs the parser.
#[test]
fn the_parser_is_claimed_run_by_the_one_loader_alone() {
    use atomos_config::expectations::PARSER_RUN_BY_THE_LOADER_ALONE;
    let expectations = claims(indoc! {"
        pools:
          - name: data
            disks: 2
            datasets:
              - name: srv
                path: /srv
    "});
    let parsing = claim(&expectations, PARSER_RUN_BY_THE_LOADER_ALONE);
    let Check::CommandSucceeds { argv } = &parsing.check else {
        panic!("asked by a command: {:?}", parsing.check);
    };
    let script = argv.get(2).map_or("", String::as_str);
    assert_eq!(argv.get(..2), Some(&["sh".to_owned(), "-c".to_owned()][..]));
    for named in [
        "for directory in /etc/systemd/system.control /run/systemd/system.control",
        "/usr/lib/systemd/system /run/systemd/generator.late; do",
        "found=$(grep -rlF -D skip -- apparmor_parser \"$@\")\n[ $? -le 1 ] || ",
        "[ \"$file\" = /etc/systemd/system/atomos-apparmor-profiles.service ] && continue\n",
    ] {
        assert!(script.contains(named), "{named}:\n{script}");
    }
    let Breaker::Commands { breaks, mends, .. } = &parsing.breaker else {
        panic!("broken by commands: {:?}", parsing.breaker);
    };
    assert!(
        breaks.contains("ExecStart=/usr/sbin/apparmor_parser --version")
            && breaks.contains("/etc/systemd/system/atomos-broken-parser.service"),
        "{breaks}"
    );
    assert!(mends.starts_with("rm -f ") && mends.contains("atomos-broken-parser.service"));
    assert_eq!(parsing.level, Level::Two);
    assert_eq!(parsing.origin, Origin::defaulted("hardening"));
}

/// Verifies: STD-SEC-38, M4.9, REQ-SEC-150. Technique: partition -- a
/// member of a site's cluster, a machine with a pool outside one, one
/// that holds the way to sleep (decision 0400), and a machine with none of
/// them. Oracle: specification (measurement 0400: k3s's
/// containerd confines its containers only where the parser is on the
/// node; the coordinator's ruling of 2026-12-30: on every member, no two
/// differing).
///
/// `AppArmor`'s parser is in the image of every member of a cluster, for
/// k3s's containerd, and of every machine with an enforced unit, for its
/// loader -- and on no other; where it is, the claim that names its two
/// runners is made.
#[test]
fn the_parser_is_on_every_member_of_a_cluster_and_beside_every_enforced_unit() {
    use atomos_config::expectations::{PARSER_RUN_BY_THE_LOADER_ALONE, enforced_on, parser_on};
    let member = super::common::configurations()
        .into_iter()
        .map(|(_, config)| config)
        .find(|config| config.cluster.is_some())
        .expect("the acceptance tests' cluster");
    let pooled = alone(
        "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
         path: /srv\n",
    )
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    // The holder of the way to sleep is enforced where it holds (decision
    // 0400): on hardware that may sleep, what is recommended where the file
    // says nothing.
    let sleeping =
        alone("").unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    let neither = alone("sleep: never\n")
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    for (config, on) in [
        (&member, true),
        (&pooled, true),
        (&sleeping, true),
        (&neither, false),
    ] {
        let name = config.name.value.host_name();
        assert_eq!(parser_on(config), on, "{name}");
        assert_eq!(
            atomos_config::expectations::derive(config)
                .iter()
                .any(|claim| claim.id == PARSER_RUN_BY_THE_LOADER_ALONE),
            on,
            "{name}"
        );
    }
    assert_eq!(
        enforced_on(&pooled),
        ["atomos-resident.service", "atomos-zfs-arc.service"]
    );
    assert_eq!(enforced_on(&sleeping), ["atomos-resident.service"]);
    assert_eq!(enforced_on(&neither), Vec::<String>::new());
}

// --- the ptrace scope, from what the image contains (Q-577) ------------

/// A part a configuration may contain, as the lines it writes and the
/// account it needs: what [`a_configuration_of`] puts together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// A desktop session for `ada`, a person.
    DesktopSession,
    /// A kiosk's one page, shown as the service account `kiosk`.
    Kiosk,
    /// Debian packages of a developer's, installed into the image.
    DeveloperPackages,
    /// A person's account with a login shell and no desktop session.
    Login,
}

/// The configuration of `parts`, each account it needs declared once.
fn a_configuration_of(parts: &[Part]) -> String {
    let mut users = String::new();
    let mut rest = String::new();
    for part in parts {
        match part {
            Part::DesktopSession => {
                users.push_str("  - name: ada\n    service: false\n    shell: /bin/bash\n");
                rest.push_str("desktop:\n  users: [ada]\n");
            }
            Part::Kiosk => {
                users.push_str("  - name: kiosk\n    service: true\n");
                rest.push_str("kiosk:\n  user: kiosk\n  url: \"https://example.com/lobby\"\n");
            }
            Part::DeveloperPackages => rest.push_str("packages: [gdb, strace]\n"),
            Part::Login => {
                users.push_str("  - name: bob\n    service: false\n    shell: /bin/bash\n");
            }
        }
    }
    if users.is_empty() {
        rest
    } else {
        format!("users:\n{users}{rest}")
    }
}

/// The ptrace claim of the configuration `source`: the value it asks
/// `sysctl` for, and its breaker.
fn ptrace_claim(source: &str) -> (String, Breaker) {
    let claims = claims(source);
    let ptrace = claim(&claims, "hardening:ptrace");
    let Check::KernelSetting {
        name,
        value,
        held: true,
    } = &ptrace.check
    else {
        panic!("a kernel setting's claim: {:?}", ptrace.check);
    };
    assert_eq!(name, PTRACE_SCOPE);
    (value.clone(), ptrace.breaker.clone())
}

/// Verifies: REQ-SEC-131, REQ-SEC-132. Technique: partition. Oracle:
/// specification (Q-577 as amended on 2026-12-23).
#[test]
fn a_desktop_session_traces_what_it_starts_and_every_other_image_nothing() {
    // Partition over the image's contents: with a desktop session, scope
    // 1, where a debugger started from its terminal traces what it starts;
    // a kiosk's one page, which has no person and no terminal, scope 2; a
    // developer's packages without a session, scope 2; a person's login
    // without a session, scope 2 (Q-577 names the desktop session, not a
    // person at the console); nothing at all, scope 2.
    for (parts, scope, value) in [
        (&[Part::DesktopSession][..], PtraceScope::Descendants, "1"),
        (
            &[Part::DesktopSession, Part::DeveloperPackages][..],
            PtraceScope::Descendants,
            "1",
        ),
        (&[Part::Kiosk][..], PtraceScope::Administrators, "2"),
        (
            &[Part::DeveloperPackages][..],
            PtraceScope::Administrators,
            "2",
        ),
        (&[Part::Login][..], PtraceScope::Administrators, "2"),
        (&[][..], PtraceScope::Administrators, "2"),
    ] {
        let source = a_configuration_of(parts);
        let config =
            alone(&source).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(PtraceScope::of(&config), scope, "{parts:?}");
        assert_eq!(ptrace_claim(&source).0, value, "{parts:?}");
        // Claimed once: the one row of the one table.
        assert_eq!(
            claims(&source)
                .iter()
                .filter(|claim| claim.id == "hardening:ptrace")
                .count(),
            1,
            "{parts:?}"
        );
    }
}

/// Verifies: REQ-SEC-131. Technique: partition. Oracle: specification
/// (CONTRIBUTING §6, a claim names the line that decided it).
#[test]
fn the_ptrace_claims_name_the_desktop_block_that_decided_them_and_break_by_another_value() {
    // Where a desktop session decides the scope, a failed claim points at
    // the block that asked for it -- a block is placed where its first
    // entry begins, line 6 below `desktop:` -- and so does the claim of the
    // forced writes, whose word the scope chose; elsewhere both are the
    // default nobody wrote. Either way the scope is broken as its kind is
    // (Q-230): the test daemon writes another value -- one less -- and the
    // one it held back; Yama lets root lower and raise a scope below 3.
    let source = a_configuration_of(&[Part::DesktopSession]);
    let desktop = claims(&source);
    for id in ["hardening:ptrace", "hardening:kernel/proc_mem"] {
        let origin = &claim(&desktop, id).origin;
        assert_eq!(
            (origin.field(), origin.line()),
            ("desktop", Some(6)),
            "{id}: {source}"
        );
    }
    assert_eq!(ptrace_claim(&source).1, Breaker::OfItsKind);

    let nothing = claims("");
    for id in ["hardening:ptrace", "hardening:kernel/proc_mem"] {
        let origin = &claim(&nothing, id).origin;
        assert_eq!((origin.field(), origin.line()), ("hardening", None), "{id}");
    }
    assert_eq!(ptrace_claim("").1, Breaker::OfItsKind);
}

/// Verifies: REQ-SEC-131, REQ-SEC-227. Technique: partition. Oracle: the
/// kernel's `proc_mem.force_override` in
/// `Documentation/admin-guide/kernel-parameters.txt`.
#[test]
fn a_desktop_session_s_tracer_writes_its_breakpoints_and_nobody_else_anywhere() {
    // Partition over the image's contents (Q-575, Q-577; measurement
    // 0063's amendment of 2026-12-30): with a desktop session the kernel
    // lets a process's own tracer write through /proc/<pid>/mem to what
    // it mapped read-only -- a debugger's breakpoints -- and nobody else
    // (`ptrace`); without one, nobody at all (`never`). Every other word
    // is every image's, in the same order, and the scope's word is the
    // last. Either way the claim asks what both words refuse alike: a
    // write forced by a process that traces nothing.
    let every_image = kernel_command_line(PtraceScope::Administrators);
    let every_image = &every_image[..every_image.len() - 1];
    for (parts, word) in [
        (
            &[Part::DesktopSession][..],
            "proc_mem.force_override=ptrace",
        ),
        (&[Part::Kiosk][..], "proc_mem.force_override=never"),
        (&[Part::Login][..], "proc_mem.force_override=never"),
        (&[][..], "proc_mem.force_override=never"),
    ] {
        let config = alone(&a_configuration_of(parts))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let words = kernel_command_line(PtraceScope::of(&config));
        assert_eq!(words.last(), Some(&word), "{parts:?}");
        assert_eq!(words[..words.len() - 1], *every_image, "{parts:?}");
        let expectations = claims(&a_configuration_of(parts));
        let Check::CommandOutputContains { needle, .. } =
            &claim(&expectations, "hardening:kernel/proc_mem").check
        else {
            panic!("an output claim");
        };
        assert_eq!(needle, "Input/output error");
    }
    // No word of every image's names the parameter the scope decides: the
    // scope's word is the only one of its name, and so the last of it.
    assert!(
        every_image
            .iter()
            .all(|word| !word.starts_with("proc_mem.force_override")),
        "{every_image:?}"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-131, REQ-SEC-132. Technique: property,
    /// combinatorial. Oracle: invariant (Q-577; measurement 0063's
    /// amendment of 2026-12-30).
    ///
    /// Over every combination of the parts a configuration may contain:
    /// an image without a desktop session never runs below scope 2, one
    /// with a session runs at 1, whatever else it carries beside it -- and
    /// the word of the command line the claims hold the kernel to is
    /// always the one of the scope the claims hold Yama to.
    #[test]
    fn no_image_without_a_desktop_session_runs_below_scope_2(
        parts in proptest::sample::subsequence(
            vec![Part::DesktopSession, Part::Kiosk, Part::DeveloperPackages, Part::Login],
            0..=4,
        ),
    ) {
        let source = a_configuration_of(&parts);
        // A combination the schema refuses (a kiosk beside a session) is
        // no image at all.
        let Ok(config) = alone(&source) else {
            prop_assert!(parts.contains(&Part::DesktopSession) && parts.contains(&Part::Kiosk));
            return Ok(());
        };
        let value: u8 = ptrace_claim(&source).0.parse().expect("a number");
        if parts.contains(&Part::DesktopSession) {
            prop_assert_eq!(value, 1);
        } else {
            prop_assert!(value >= 2, "{source}");
        }
        let scope = PtraceScope::of_value(&value.to_string()).expect("a scope atomos sets");
        prop_assert_eq!(scope, PtraceScope::of(&config));
        let expectations = claims(&source);
        let Check::CommandSucceeds { argv } =
            &claim(&expectations, "hardening:kernel/command_line").check
        else {
            panic!("a command's answer");
        };
        prop_assert!(argv.iter().any(|word| word == scope.forced_writes()), "{argv:?}");
        prop_assert_eq!(
            argv.iter()
                .filter(|word| word.starts_with("proc_mem.force_override="))
                .count(),
            1
        );
    }
}

/// Verifies: M4.9, D-20261230-0038-3. Technique: scenario -- a member of
/// the acceptance tests' cluster. Oracle: specification
/// (`systemd.socket(5)`: a service of an `Accept=no` socket is started for
/// a connection and handed the socket; the coordinator's note coretech-r96
/// A-1).
///
/// On a member the founding's unit is enforced: its profile, of its name,
/// is claimed enforced and taken away with no unit stopped -- the unit runs
/// for a connection alone, and a start of its own would answer nobody --
/// and mended by the one loader of every enforced profile alone; its order
/// after that loader is asked of the unit and broken by a copy of it; the
/// one loader is held under its ceiling.
#[test]
fn the_founding_s_unit_is_enforced_on_every_member() {
    use atomos_config::expectations::{UnitHolding, derive, enforced_on, holding};
    let member = super::common::configurations()
        .into_iter()
        .map(|(_, config)| config)
        .find(|config| config.cluster.is_some())
        .expect("the acceptance tests' cluster");
    assert!(
        enforced_on(&member)
            .iter()
            .any(|unit| unit == "atomos-cluster-founding.service")
    );
    let expectations = derive(&member);
    let enforced = claim(
        &expectations,
        "hardening:apparmor/enforced/atomos-cluster-founding",
    );
    assert_eq!(
        enforced.breaker,
        Breaker::Commands {
            breaks: "printf %s atomos-cluster-founding > /sys/kernel/security/apparmor/.remove"
                .to_owned(),
            mends: "systemctl restart atomos-apparmor-profiles.service".to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    let ordered = claim(
        &expectations,
        "hardening:apparmor/loaded_before/atomos-cluster-founding.service",
    );
    assert_eq!(
        ordered.check,
        Check::CommandOutputContains {
            argv: [
                "systemctl",
                "show",
                "--property=After",
                "atomos-cluster-founding.service"
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "atomos-apparmor-profiles.service".to_owned(),
        }
    );
    let Breaker::Commands { breaks, mends, .. } = &ordered.breaker else {
        panic!("broken by commands: {:?}", ordered.breaker);
    };
    assert!(
        breaks.contains("/etc/systemd/system/atomos-cluster-founding.service > "),
        "{breaks}"
    );
    assert_eq!(
        mends,
        "rm /run/systemd/system.control/atomos-cluster-founding.service && systemctl \
         daemon-reload"
    );
    assert_eq!(
        holding(&member, "atomos-apparmor-profiles.service"),
        UnitHolding::Claimed
    );
}

/// Verifies: STD-SEC-38, STD-SEC-77, M4.9, decision 0269 point 3.
/// Technique: partition -- a desktop machine, a machine without a desktop.
/// Oracle: specification (the unit that puts the consoles back on the
/// screen runs only as a failure halts the machine).
///
/// A desktop machine's unit that puts its consoles back on the screen as a
/// failure halts it is enforced, never debt: its order after the one
/// loader is claimed, and the parser run by that loader alone; no claim
/// asks its profile loaded on the running machine, where it does not run
/// -- broken there, the unit started again would put the consoles on a
/// person's screen. A machine without a desktop has no such unit.
#[test]
fn a_desktop_s_halting_consoles_are_enforced_and_claimed_only_where_a_running_machine_shows_it() {
    use atomos_config::expectations::{
        ENFORCED, PARSER_RUN_BY_THE_LOADER_ALONE, UNPROFILED, enforced_on,
    };
    let unit = atomos_config::schema::desktop::CONSOLES_HALTED_UNIT;
    let profile = unit.trim_end_matches(".service");
    let desktop = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n";
    assert!(ENFORCED.contains(&unit));
    assert!(UNPROFILED.iter().all(|row| row.unit != unit));
    let config =
        alone(desktop).unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    assert_eq!(enforced_on(&config), [unit]);
    let expectations = claims(desktop);
    let ordered = claim(
        &expectations,
        &format!("hardening:apparmor/loaded_before/{unit}"),
    );
    assert!(
        matches!(&ordered.check, Check::CommandOutputContains { needle, .. }
            if needle == "atomos-apparmor-profiles.service"),
        "{:?}",
        ordered.check
    );
    claim(&expectations, PARSER_RUN_BY_THE_LOADER_ALONE);
    assert!(
        expectations
            .iter()
            .all(|claim| claim.id != format!("hardening:apparmor/enforced/{profile}")),
        "a running machine is asked the profile of a unit it runs only as it halts"
    );
    let none =
        alone("").unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    assert_eq!(enforced_on(&none), Vec::<String>::new());
}
