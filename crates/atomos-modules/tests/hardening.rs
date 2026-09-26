// SPDX-License-Identifier: Apache-2.0

//! The promises every image keeps.
//!
//! Each of these is also a derived expectation, which is the point: the claim
//! and the thing that makes it true are two halves of one statement, and a
//! test that only asked one of them would let them drift apart.

mod base;

use atomos_config::{expectations, parse};
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::Build;
use atomos_modulekit::{Rootfs, Sources};

fn build(source: &str) -> Rootfs {
    let config = parse("gw.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &base::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

fn text(image: &Rootfs, path: &str) -> String {
    String::from_utf8(
        image
            .read(path)
            .unwrap_or_else(|| panic!("{path} is not a file in the image"))
            .to_vec(),
    )
    .expect("a text file")
}

const CONSUMER: &str = "schema: 2\nname: laptop\nnetworks:\n  - name: office\n    \
                        role: consumer\n    address: dhcp\n";
const PROVIDER: &str = "schema: 2\nname: gw\nnetworks:\n  - name: private\n    \
                        role: provider\n    vlan: 10\n    address: 192.168.10.1/24\ndns:\n  \
                        upstream: [9.9.9.9, 149.112.112.112]\n";

// --- what every image gets ---------------------------------------------

#[test]
fn every_image_is_hardened_without_being_asked() {
    // There is no block for this and there will not be one: §12 says hardening
    // is the default and not switchable, so a configuration with nothing in it
    // still gets all of it.
    let settings = text(
        &build("schema: 2\nname: gw\n"),
        "/etc/sysctl.d/90-atomos.conf",
    );

    for wanted in [
        "net.ipv4.tcp_syncookies = 1",
        "net.ipv4.conf.all.rp_filter = 1",
        "net.ipv4.conf.default.rp_filter = 1",
        "net.ipv4.conf.all.accept_redirects = 0",
        "net.ipv4.conf.all.send_redirects = 0",
        "net.ipv4.conf.all.accept_source_route = 0",
        "net.ipv4.conf.all.log_martians = 1",
        "kernel.randomize_va_space = 2",
        "kernel.kptr_restrict = 2",
        "kernel.dmesg_restrict = 1",
    ] {
        assert!(
            settings.contains(wanted),
            "{wanted} is missing:\n{settings}"
        );
    }
}

#[test]
fn ipv6_is_off_rather_than_partially_supported() {
    let settings = text(
        &build("schema: 2\nname: gw\n"),
        "/etc/sysctl.d/90-atomos.conf",
    );
    assert!(
        settings.contains("net.ipv6.conf.all.disable_ipv6 = 1"),
        "{settings}"
    );
    assert!(
        settings.contains("net.ipv6.conf.default.disable_ipv6 = 1"),
        "{settings}"
    );
}

#[test]
fn every_setting_the_expectations_claim_is_a_setting_something_writes() {
    // The rule this file exists for. Each hardening expectation names a
    // sysctl and a value; the image has to contain that pair, or the claim is
    // a sentence in a document.
    use atomos_config::expectations::Check;

    for source in [CONSUMER, PROVIDER] {
        let config = parse("gw.yaml", source).expect("the fixture parses");
        let image = build(source);
        let settings = text(&image, "/etc/sysctl.d/90-atomos.conf");

        for claim in expectations::derive(&config) {
            let Some(rest) = claim.id.strip_prefix("hardening:") else {
                continue;
            };
            // Two of the standing promises are not settings: that no image
            // carries private key material, and that nothing periodic tries to
            // administer the machine. Nothing in a sysctl file could say either,
            // and the machine is asked instead.
            if matches!(claim.check, Check::NoPrivateKeyMaterial { .. })
                || rest.starts_with("not_periodic/")
            {
                continue;
            }
            let Check::CommandOutputContains { argv, needle } = &claim.check else {
                panic!("{} is not a sysctl claim any more", claim.id);
            };
            let key = argv.last().expect("the setting it asks about");
            if key == "kernel.modules_disabled" {
                // Claimed too, and kept by a unit rather than by a file --
                // the master prompt says *after boot* and means it.
                continue;
            }
            assert!(
                settings.contains(&format!("{key} = {needle}")),
                "hardening:{rest} claims {key} is {needle}, and the image does not say so:\n\
                 {settings}"
            );
        }
    }
}

// --- what the role decides ---------------------------------------------

#[test]
fn a_machine_that_runs_a_network_forwards_and_one_that_joins_does_not() {
    // The one setting the configuration decides, and it decides it without a
    // field: a consumer-only machine that forwards is a router nobody asked
    // for, and nothing on its own network would notice.
    assert!(
        text(&build(PROVIDER), "/etc/sysctl.d/90-atomos.conf").contains("net.ipv4.ip_forward = 1")
    );
    assert!(
        text(&build(CONSUMER), "/etc/sysctl.d/90-atomos.conf").contains("net.ipv4.ip_forward = 0"),
        "and it says so rather than leaving the line out"
    );
}

#[test]
fn the_step_says_which_of_the_two_it_is() {
    let config = parse("gw.yaml", PROVIDER).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let steps = plan::steps_of(&plan, "hardening");
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].step.summary, "harden the kernel, and route");
}

// --- the one thing that cannot be a file -------------------------------

#[test]
fn module_loading_is_locked_after_boot_rather_than_during_it() {
    // kernel.modules_disabled cannot be undone, and setting it while the
    // machine is still finding its hardware is setting it before the drivers
    // for that hardware have loaded.
    let image = build("schema: 2\nname: gw\n");
    let settings = text(&image, "/etc/sysctl.d/90-atomos.conf");
    assert!(
        !settings.contains("modules_disabled"),
        "not in the file systemd applies early:\n{settings}"
    );

    let unit = text(&image, "/etc/systemd/system/atomos-seal-kernel.service");
    assert!(unit.contains("kernel.modules_disabled=1"), "{unit}");
    assert!(unit.contains("Type=oneshot"), "{unit}");
    assert!(
        unit.contains("After=multi-user.target"),
        "after the system is up: {unit}"
    );
    assert!(
        image.exists("/etc/systemd/system/multi-user.target.wants/atomos-seal-kernel.service"),
        "and it is enabled"
    );
}

#[test]
fn the_unit_that_cannot_be_hardened_says_which_part_it_lifted_and_why() {
    // §5a: a shared standard is not a parameter, and where something genuinely
    // cannot live under it that is a documented decision in one place. The
    // unit carries the documentation, so somebody finding it on a running
    // machine finds the reason with it.
    let unit = text(
        &build("schema: 2\nname: gw\n"),
        "/etc/systemd/system/atomos-seal-kernel.service",
    );

    assert!(
        !unit.contains("ProtectKernelTunables=yes"),
        "the directive is gone, though the reason names it: {unit}"
    );
    assert!(!unit.contains("DynamicUser"), "it runs as root: {unit}");
    assert!(unit.contains("Excepted from the baseline"), "{unit}");
    assert!(
        unit.contains("ProtectKernelTunables and ProcSubset lifted"),
        "{unit}"
    );
    assert!(
        !unit.contains("ProcSubset=pid"),
        "both are gone, not only the one that is easy to think of: with ProcSubset=pid there \
         is no /proc/sys to write. This unit failed to start on a booted machine until the \
         second one went with it:\n{unit}"
    );

    // And nothing else went with it.
    for kept in [
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectKernelModules=yes",
        "RestrictSUIDSGID=yes",
        "SystemCallFilter=@system-service",
    ] {
        assert!(unit.contains(kept), "{kept} is missing from:\n{unit}");
    }
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::{Module as _, Step};

    let mut image = base::image();
    let Err(error) = atomos_modules::hardening::Hardening.run(
        &Step::new("hardening", "harden the kernel"),
        &mut Build {
            image: &mut image,
            sources: &base::nothing_to_read(),
            sandbox: &base::Nothing,
            written: &atomos_modulekit::Written::default(),
        },
    ) else {
        panic!("a step with no forwarding answer should be refused");
    };
    assert!(error.to_string().contains("forwarding"), "{error}");
}

#[test]
fn a_tree_that_refuses_the_write_says_which_file() {
    use atomos_modulekit::{Module as _, Step};

    let mut blocked = Rootfs::new();
    blocked.link("/etc", "usr/etc").expect("a link");

    let Err(error) = atomos_modules::hardening::Hardening.run(
        &Step::new("hardening", "harden the kernel").with("forwards", "false"),
        &mut Build {
            image: &mut blocked,
            sources: &base::nothing_to_read(),
            sandbox: &base::Nothing,
            written: &atomos_modulekit::Written::default(),
        },
    ) else {
        panic!("nothing can be written through a link");
    };
    assert!(error.to_string().contains("sysctl.d"), "{error}");
}
