// SPDX-License-Identifier: Apache-2.0

//! The standing hardening every image claims, and forwarding.

use std::collections::BTreeSet;

use atomos_config::expectations::{
    Breaker, Check, Level, PTRACE_SCOPE, PtraceScope, UDF_SIGNATURES, Why, blocklist,
    kernel_command_line, udisks_mount_options,
};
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
        "hardening:source_route",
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
    let Breaker::Commands { breaks, mends } = &kernel.breaker else {
        panic!("broken by its module's commands");
    };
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

    // udisks: the whole file, so that a line allowing `rw` again -- in
    // `[defaults]`, for UDF, or for UDF named on another signature, before
    // the lines that refuse it or after them -- fails the claim.
    let udisks = find("hardening:filesystems/udisks_udf_read_only");
    let text = udisks_mount_options();
    assert_eq!(
        udisks.check,
        Check::FileEquals {
            path: "/etc/udisks2/mount_options.conf".to_owned(),
            content: text.trim().to_owned(),
        }
    );
    assert_eq!(udisks.breaker, Breaker::OfItsKind);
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
    let nothing = alone("").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for word in kernel_command_line(&nothing) {
        let id = match word {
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
            "proc_mem.force_override=never" => "hardening:kernel/proc_mem",
            "kfence.sample_interval=100" => "hardening:kernel/kfence",
            "kfence.deferrable=1" => "hardening:kernel/kfence_deferrable",
            "ia32_emulation=0" => "hardening:kernel/ia32",
            // The two the kernel reports nowhere: where a system call's stack
            // starts, and whether a copy was checked, are the kernel's alone
            // to see.
            "randomize_kstack_offset=on" | "hardened_usercopy=1" => continue,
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
    assert!(
        kernel_command_line(&nothing)
            .contains(&format!("kfence.sample_interval={content}").as_str())
    );
    let Breaker::Commands { breaks, mends } = &kfence.breaker else {
        panic!("a breaker of its own");
    };
    assert_eq!(breaks, &format!("echo 0 > {path}"));
    assert_eq!(mends, &format!("echo {content} > {path}"));
    // The rest are read once, as the kernel boots.
    for id in claimed.iter().filter(|id| **id != kfence.id) {
        assert!(matches!(find(id).breaker, Breaker::Unbreakable(..)), "{id}");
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
    let Check::CommandOutputContains { needle, .. } = &claim.check else {
        panic!("expected a command check");
    };
    assert_eq!(
        needle, "0",
        "a machine that runs no network does not forward"
    );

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
    let Check::CommandOutputContains { needle, .. } = &claim.check else {
        panic!("expected a command check");
    };
    assert_eq!(needle, "1", "a machine that runs a network is a router");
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
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("broken by its module's commands: {:?}", claim.breaker);
    };
    assert_eq!(breaks, "touch /etc/ssl/certs/ssl-cert-snakeoil.pem");
    assert_eq!(mends, "rm -f /etc/ssl/certs/ssl-cert-snakeoil.pem");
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
        let Check::CommandSucceeds { argv } = &claim.check else {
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
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            panic!("broken by a drop-in: {:?}", claim.breaker);
        };
        let file = format!("'/run/systemd/system/{unit}.d'/atomos-broken.conf");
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
    let nothing = alone("").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(argv[4..], *kernel_command_line(&nothing));
    assert!(matches!(claim.breaker, Breaker::Unbreakable(..)));
}

#[test]
#[ignore = "an oracle: needs sh, tr and sed, and the mechanism stage runs it"]
fn the_command_line_claim_fails_where_a_word_is_taken_back_or_missing() {
    // Asked of a line of the test's own in place of `/proc/cmdline`: held
    // where it is the image's, failed where a later word takes one back, a
    // quoted one and one spelt with `-` for `_` among them, and where one
    // is not there -- each named; and where the line cannot be read.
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
    let nothing = alone("").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let words = kernel_command_line(&nothing);
    let image = format!(
        "atomos.upper_size=50% {} roothash=00 systemd.gpt_auto=0\n",
        words.join(" ")
    );
    let asked = |line: &str| {
        std::fs::write(&file, line).expect("written");
        let out = atomos_testkit::run::command(&argv[0])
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
    assert_eq!(said.lines().count(), words.len(), "{said}");
    std::fs::remove_file(&file).expect("removed");
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..3])
        .arg(&file)
        .args(&argv[4..])
        .output()
        .expect("sh runs");
    assert_eq!(out.status.code(), Some(2), "a line that cannot be read");
}

#[test]
#[ignore = "an oracle: needs sh and find, and the mechanism stage runs it"]
fn the_no_snakeoil_claim_fails_where_any_of_the_pair_is() {
    // Asked of a tree of the test's own: held with none of it, and failed by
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
        let out = atomos_testkit::run::command(&argv[0])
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
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            panic!("broken by commands: {:?}", claim.breaker);
        };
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
                 /etc/systemd/system/'{unit}'; }}"
            )),
            "{breaks}"
        );
        assert_eq!(
            mends,
            &format!(
                "systemctl disable --quiet '{unit}' && rm -f /etc/systemd/system/'{unit}' && \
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
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("broken by commands: {:?}", claim.breaker);
    };
    assert!(
        breaks.starts_with(
            "printf '[Service]\\nType=oneshot\\nExecStart=/bin/true\\n' > \
             /etc/systemd/system/atomos-broken-pids.service"
        ),
        "{breaks}"
    );
    assert_eq!(
        mends,
        "rm -f /etc/systemd/system/atomos-broken-pids.service && systemctl daemon-reload"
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

/// Verifies: STD-SEC-38 (any denial fails the test). Technique:
/// partition -- a journal without a refusal, one with, one the test
/// daemon could not read whole.
/// Oracle: the kernel's audit record of a refusal, `apparmor="DENIED"`.
#[test]
fn a_refusal_of_apparmor_in_this_boot_fails_the_claim_on_every_image() {
    let id = "hardening:apparmor/nothing_denied";
    // The test daemon's read of the whole journal, asked of this boot.
    let journal = |said: &str, status: u8| {
        vec![(
            "atomos-testd",
            format!(
                "#!/bin/sh\n[ \"$*\" = 'read-journal --boot --output=cat --no-pager' ] || exit 9\n\
                 printf '%s\\n' '{said}'\nexit {status}\n"
            ),
        )]
    };
    let (passed, said) = script_against(
        "",
        id,
        &journal(
            "audit: type=1400 apparmor=\"ALLOWED\" operation=\"open\"",
            0,
        ),
        None,
    );
    assert!(passed, "{said}");
    let denied = "audit: type=1400 apparmor=\"DENIED\" operation=\"open\" profile=\"unbound\"";
    let (passed, said) = script_against("", id, &journal(denied, 0), None);
    assert!(!passed && said.contains(denied), "{said}");
    let (passed, said) = script_against("", id, &journal("", 1), None);
    assert!(!passed && said.contains("could not be read"), "{said}");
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

/// The ptrace claim of the configuration `source`, and its value.
fn ptrace_claim(source: &str) -> (String, Breaker) {
    let claims = claims(source);
    let ptrace = claim(&claims, "hardening:ptrace");
    let Check::CommandOutputContains { argv, needle } = &ptrace.check else {
        panic!("a sysctl claim: {:?}", ptrace.check);
    };
    assert_eq!(argv, &["sysctl", "-n", PTRACE_SCOPE]);
    (needle.clone(), ptrace.breaker.clone())
}

/// Verifies: R18.4, R18.9. Technique: partition. Oracle: specification.
#[test]
fn a_desktop_session_traces_what_it_starts_and_every_other_image_nothing() {
    // Partition over the image's contents (Q-577; the confinement
    // architecture's 3.1, ptrace): with a desktop session, scope 1, where a
    // debugger started from its terminal traces what it starts; a kiosk's
    // one page, which has no terminal, scope 2; a developer's packages
    // without a session, scope 2; a person's login without a session, scope
    // 2; nothing at all, scope 2. Oracle: the
    // decision's values, as the kernel's Yama reads them.
    for (parts, scope, value) in [
        (&[Part::DesktopSession][..], PtraceScope::Descendants, "1"),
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
        assert_eq!(scope.value(), value, "{parts:?}");
        assert_eq!(ptrace_claim(&source).0, value, "{parts:?}");
    }
}

/// Verifies: R18.9. Technique: partition. Oracle: specification.
#[test]
fn the_forced_writes_claim_is_placed_where_the_scope_that_chose_its_word_was_decided() {
    // Partition over the image's contents (measurement 0063's amendment of
    // 2026-12-24): with a desktop session the word is `ptrace`, decided by
    // the desktop block, and the claim points there; elsewhere it is the
    // default nobody wrote. Either way what it asks is what both words
    // refuse alike: a write forced by a process that traces nothing.
    for (parts, origin) in [
        (&[Part::DesktopSession][..], ("desktop", Some(6))),
        (&[Part::Login][..], ("hardening", None)),
    ] {
        let source = a_configuration_of(parts);
        let expectations = claims(&source);
        let proc_mem = claim(&expectations, "hardening:kernel/proc_mem");
        assert_eq!(
            (proc_mem.origin.field.as_str(), proc_mem.origin.line),
            origin,
            "{source}"
        );
        let Check::CommandOutputContains { needle, .. } = &proc_mem.check else {
            panic!("an output claim");
        };
        assert_eq!(needle, "Input/output error");
    }
}

/// Verifies: R18.9. Technique: partition. Oracle: specification.
#[test]
fn the_ptrace_claim_names_the_desktop_block_that_decided_it_and_breaks_by_another_value() {
    // Where a desktop session decides the scope, a failed claim points at
    // the block that asked for it (§6) -- a block is placed where its
    // first entry begins, line 6 below `desktop:`; elsewhere it is the
    // default nobody wrote. Either way the breaker sets another value and sets it back
    // (Q-230): Yama lets root lower and raise a scope below 3.
    let source = a_configuration_of(&[Part::DesktopSession]);
    let desktop = claims(&source);
    let origin = &claim(&desktop, "hardening:ptrace").origin;
    assert_eq!(origin.field, "desktop");
    assert_eq!(origin.line, Some(6), "{source}");
    let (_, breaker) = ptrace_claim(&source);
    assert_eq!(
        breaker,
        Breaker::Commands {
            breaks: "sysctl -q -w 'kernel.yama.ptrace_scope=0'".to_owned(),
            mends: "sysctl -q -w 'kernel.yama.ptrace_scope=1'".to_owned(),
        }
    );

    let nothing = claims("");
    let origin = &claim(&nothing, "hardening:ptrace").origin;
    assert_eq!((origin.field.as_str(), origin.line), ("hardening", None));
    assert_eq!(
        ptrace_claim("").1,
        Breaker::Commands {
            breaks: "sysctl -q -w 'kernel.yama.ptrace_scope=1'".to_owned(),
            mends: "sysctl -q -w 'kernel.yama.ptrace_scope=2'".to_owned(),
        }
    );
}

/// Verifies: R18.4, R18.9. Technique: partition. Oracle: specification.
#[test]
fn a_desktop_session_s_tracer_writes_its_breakpoints_and_nobody_else_anywhere() {
    // Partition over the image's contents (Q-575, Q-577): with a desktop
    // session the kernel lets a process's own tracer write through
    // /proc/<pid>/mem to what it mapped read-only -- a debugger's
    // breakpoints -- and nobody else (the kernel's `ptrace` mode); without
    // one, nobody at all (`never`). Every other word is every image's. The
    // oracle is the kernel's own documentation of `proc_mem.force_override`.
    for (parts, word) in [
        (
            &[Part::DesktopSession][..],
            "proc_mem.force_override=ptrace",
        ),
        (&[Part::Kiosk][..], "proc_mem.force_override=never"),
        (&[][..], "proc_mem.force_override=never"),
    ] {
        // Every other word is the same on every image: the ones an image
        // of the developer's packages alone carries.
        let every_image: Vec<&str> = {
            let plain = alone(&a_configuration_of(&[Part::DeveloperPackages]))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let words = kernel_command_line(&plain);
            words[..words.len() - 1].to_vec()
        };
        let config = alone(&a_configuration_of(parts))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let words = kernel_command_line(&config);
        assert_eq!(words.last(), Some(&word), "{parts:?}");
        assert_eq!(words[..words.len() - 1], every_image[..], "{parts:?}");
        assert_eq!(PtraceScope::of(&config).forced_writes(), word);
    }
}

/// Verifies: R18.9. Technique: boundary. Oracle: specification.
#[test]
fn a_scope_reads_back_from_its_value_and_no_other_value_is_one() {
    // Yama's values 0 to 3 (the kernel's Yama.rst): 1 and 2 are the two
    // atomos sets, each read back as itself; 0 and 3, either side of them,
    // and a value outside Yama's range are none.
    for scope in [PtraceScope::Descendants, PtraceScope::Administrators] {
        assert_eq!(PtraceScope::of_value(scope.value()), Some(scope));
    }
    for value in ["0", "3", "4", "", "1 "] {
        assert_eq!(PtraceScope::of_value(value), None, "{value:?}");
    }
}

proptest! {
    /// Verifies: R18.4, R18.9. Technique: property, combinatorial. Oracle: invariant.
    /// The invariant of Q-577, over every combination of the parts a
    /// configuration may contain: an image without a desktop session never
    /// runs below scope 2, and one with a session runs at 1 -- whatever else
    /// it carries beside it.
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
            return Ok(());
        };
        let value: u8 = ptrace_claim(&source).0.parse().expect("a number");
        prop_assert_eq!(value.to_string(), PtraceScope::of(&config).value());
        if parts.contains(&Part::DesktopSession) {
            prop_assert_eq!(value, 1);
        } else {
            prop_assert!(value >= 2, "{source}");
        }
    }
}
