// SPDX-License-Identifier: Apache-2.0

//! The standing hardening every image claims, and forwarding.

use std::collections::BTreeSet;

use atomos_config::expectations::{Breaker, Check, KERNEL_COMMAND_LINE, derive};
use indoc::indoc;

use super::config;

#[test]
fn every_image_claims_the_standing_hardening() {
    // None of it is configurable, which is exactly why it needs claiming: an
    // unchecked promise is a sentence in a document.
    let expectations = derive(&config("name: gw\n"));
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
        // is unsigned, modprobe refuses what is blocked, and squashfs is not.
        "hardening:modules/signed_only",
        "hardening:modules/lockdown",
        "hardening:blocked/protocols",
        "hardening:blocked/firewire",
        "hardening:blocked/filesystems",
        "hardening:blocked/test_drivers",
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
fn the_blocklist_is_asked_of_modprobe_and_squashfs_stays_loadable() {
    let expectations = derive(&config("name: gw\n"));
    let find = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id}"))
    };

    // What modprobe would do, asked without doing it: a blocked module is one
    // whose loading is replaced by a program that fails.
    let Check::CommandOutputContains { argv, needle } = &find("hardening:blocked/protocols").check
    else {
        panic!("a command claim");
    };
    assert_eq!(
        argv,
        &["/usr/sbin/modprobe", "--dry-run", "--verbose", "dccp"]
    );
    assert_eq!(needle, "install /bin/false");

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
fn every_word_that_hardens_the_kernel_is_asked_of_the_running_kernel() {
    // Asked of what the kernel reports, says or does -- never of
    // `/proc/cmdline`, which keeps a word the kernel did not understand as
    // faithfully as one it did.
    let expectations = derive(&config("name: gw\n"));
    let find = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id} is not claimed"))
    };
    let mut asked = BTreeSet::new();
    for word in KERNEL_COMMAND_LINE {
        let id = match *word {
            "lockdown=integrity" => "hardening:modules/lockdown",
            "module.sig_enforce=1" => "hardening:modules/signed_only",
            "init_on_alloc=1" => "hardening:kernel/init_on_alloc",
            "init_on_free=1" => "hardening:kernel/init_on_free",
            "slab_nomerge" => "hardening:kernel/slab_nomerge",
            "page_alloc.shuffle=1" => "hardening:kernel/page_alloc_shuffle",
            "vsyscall=none" => "hardening:kernel/vsyscall",
            "iommu.passthrough=0" => "hardening:kernel/iommu_translated",
            "iommu.strict=1" => "hardening:kernel/iommu_strict",
            "proc_mem.force_override=never" => "hardening:kernel/proc_mem",
            "kfence.sample_interval=100" => "hardening:kernel/kfence",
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
    assert!(KERNEL_COMMAND_LINE.contains(&format!("kfence.sample_interval={content}").as_str()));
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
    let laptop = derive(&config(indoc! {"
        name: laptop
        networks:
          - name: office
            role: consumer
            address: dhcp
    "}));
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

    let router = derive(&config(indoc! {"
        name: gw
        domain: home.arpa
        vault:
          unlock: passphrase
        networks:
          - name: private
            role: provider
            vlan: 130
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            internet: exposed
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "}));
    let claim = router
        .iter()
        .find(|expectation| expectation.id == "hardening:ip_forward")
        .expect("the forwarding claim");
    let Check::CommandOutputContains { needle, .. } = &claim.check else {
        panic!("expected a command check");
    };
    assert_eq!(needle, "1", "a machine that runs a network is a router");
}

/// The ownership claim of the snakeoil pair, as every image derives it.
fn snakeoil_owned() -> atomos_config::expectations::Expectation {
    derive(&config("name: gw\n"))
        .into_iter()
        .find(|expectation| expectation.id == "hardening:snakeoil_owned")
        .expect("every image claims who owns what is under /etc/ssl")
}

#[test]
fn every_image_claims_who_owns_the_snakeoil_pair_and_nobody_s_id_breaks_it() {
    // On every image: the pair is asked for where ssl-cert is installed, and
    // nothing under /etc/ssl may belong to an id the image gives nobody --
    // which is what the breaker leaves there, on any image.
    let claim = snakeoil_owned();
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command's answer: {:?}", claim.check);
    };
    assert_eq!(argv[..2], ["sh", "-c"]);
    assert_eq!(argv[3..], ["sh", "/"], "asked of the machine's own root");
    for asked in [
        "'root:ssl-cert 640'",
        "'root:root 644'",
        "-lname ssl-cert-snakeoil.pem",
        "! -user root -o ! -group root",
        "-nouser -o -nogroup",
        "grep -qx 'Package: ssl-cert' \"${1%/}/usr/lib/atomos/packages\"",
    ] {
        assert!(argv[2].contains(asked), "{asked:?} in {}", argv[2]);
    }
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("broken by its module's commands: {:?}", claim.breaker);
    };
    assert_eq!(
        breaks,
        "touch /etc/ssl/atomos-breaker-unowned && chown 4242424:4242424 \
         /etc/ssl/atomos-breaker-unowned"
    );
    assert_eq!(mends, "rm -f /etc/ssl/atomos-breaker-unowned");
}

#[test]
#[ignore = "an oracle: needs sh, stat and find, and the mechanism stage runs it"]
fn the_snakeoil_claim_fails_on_a_pair_that_is_missing_or_not_root_s() {
    // Asked of a tree of the test's own, whose list says it carries ssl-cert
    // (Q-402): where the pair is not there, and where it is the test's
    // account's -- as it would be the dynamic user's had the unit not given
    // it to root. A tree whose list does not name ssl-cert is not asked for
    // the pair at all.
    let claim = snakeoil_owned();
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command's answer");
    };
    let directory = tempfile::Builder::new()
        .prefix("atomos-snakeoil-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let root = directory.path();
    let asked = || {
        let out = std::process::Command::new(&argv[0])
            .args(&argv[1..4])
            .arg(root)
            .output()
            .expect("sh runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    std::fs::create_dir_all(root.join("etc/ssl/private")).expect("a directory");
    std::fs::create_dir_all(root.join("etc/ssl/certs")).expect("a directory");
    std::fs::create_dir_all(root.join("usr/lib/atomos")).expect("a directory");
    let list = root.join("usr/lib/atomos/packages");
    std::fs::write(&list, "Package: ssl-cert-extra\nVersion: 1\n").expect("written");
    let (held, said) = asked();
    assert!(held, "no ssl-cert on the list, no pair asked for: {said}");
    std::fs::write(&list, "Package: ssl-cert\nVersion: 1.1.3\n").expect("written");
    let (held, said) = asked();
    assert!(!held, "no pair at all: {said}");
    assert!(
        said.contains("ssl-cert-snakeoil.key is not root:ssl-cert 640"),
        "{said}"
    );
    std::fs::write(root.join("etc/ssl/private/ssl-cert-snakeoil.key"), "key").expect("written");
    std::fs::write(root.join("etc/ssl/certs/ssl-cert-snakeoil.pem"), "pem").expect("written");
    let (held, said) = asked();
    assert!(!held, "the pair, the test's account's: {said}");
    assert!(said.contains("is not root:ssl-cert 640"), "{said}");
}

#[test]
fn a_periodic_package_job_is_claimed_disabled_or_gone_with_the_tooling() {
    // Q-402: apt's and dpkg's timers go with the package tooling, and
    // systemd then knows no such unit; where the image keeps its tooling,
    // the timer is disabled. Broken where it is there and where it is not.
    let expectations = derive(&config("name: gw\n"));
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
        assert_eq!(
            mends,
            &format!(
                "systemctl disable --quiet '{unit}' && rm -f /etc/systemd/system/'{unit}' && \
                 systemctl daemon-reload"
            )
        );
    }
}
