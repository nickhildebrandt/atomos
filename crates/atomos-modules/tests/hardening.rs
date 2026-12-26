// SPDX-License-Identifier: Apache-2.0

//! The promises every image keeps.
//!
//! Each of these is also a derived expectation, which is the point: the claim
//! and the thing that makes it true are two halves of one statement, and a
//! test that only asked one of them would let them drift apart.

mod common;

use atomos_config::expectations;
use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::build::Build;
use atomos_modulekit::rootfs::Rootfs;

use common::build;
use common::files::text;
use common::sandboxes::Nothing;

/// A machine on a network it only uses.
fn consumer() -> atomos_config::schema::Config {
    common::on(
        "networks:\n  - name: office\n    internet: none\n",
        "networks:\n  - network: office\n",
    )
}

/// A machine whose configuration installs udisks.
fn with_udisks() -> atomos_config::schema::Config {
    common::alone(WITH_UDISKS)
}

/// A machine that runs a network.
fn provider() -> atomos_config::schema::Config {
    common::on(
        "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
         vlan: 10\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: provider\n",
    )
}

// --- what every image gets ---------------------------------------------

#[test]
fn every_image_is_hardened_without_being_asked() {
    // There is no block for this and there will not be one: §12 says hardening
    // is the default and not switchable, so a configuration with nothing in it
    // still gets all of it.
    let settings = text(&build("", &Nothing), "/etc/sysctl.d/90-atomos.conf");

    for wanted in [
        "net.ipv4.tcp_syncookies = 1",
        // Off: the firewall filters reverse paths, once.
        "net.ipv4.conf.all.rp_filter = 0",
        "net.ipv4.conf.default.rp_filter = 0",
        "net.ipv4.conf.default.arp_filter = 1",
        // Every interface, those there at boot included, which `all` and
        // `default` alone do not reach.
        "net.ipv4.conf.*.accept_redirects = 0",
        "net.ipv4.conf.*.send_redirects = 0",
        "net.ipv4.conf.default.accept_source_route = 0",
        "net.ipv6.conf.all.disable_ipv6 = 1",
        "net.ipv6.conf.default.disable_ipv6 = 1",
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

/// Verifies: REQ-LOGIN-105. Technique: partition. Oracle: specification.
#[test]
fn no_generator_of_systemd_s_opens_a_way_in_by_ssh_the_ssh_block_did_not_declare() {
    // systemd-ssh-generator binds sshd to vsock and to local sockets of its
    // own wherever sshd is installed, and fails at every boot of a virtual
    // machine without vsock: masked on every image, as systemd.generator(7)
    // disables one, with or without an `ssh` block.
    let masked = atomos_modulekit::rootfs::Content::Symlink("/dev/null".to_owned());
    for image in [
        build("", &Nothing),
        common::build_config(&provider(), &Nothing),
    ] {
        let link = image
            .entry("/etc/systemd/system-generators/systemd-ssh-generator")
            .map(|entry| entry.content.clone());
        assert_eq!(link, Some(masked.clone()));
    }
    // Each one masked is said, with why, where the module keeps them.
    assert!(
        atomos_config::expectations::MASKED_GENERATORS
            .iter()
            .all(|(generator, why)| generator.ends_with("-generator") && !why.is_empty())
    );
}

/// The generators, units, services and sockets each image closes to what
/// the machine is handed from outside it (decision 0337), as one image of
/// this module's shows them: each path with what is there, past a file's
/// two lines of header.
fn closed_to_the_outside(image: &Rootfs) -> Vec<(String, String)> {
    let laid = |path: &str| match &image.entry(path).expect(path).content {
        atomos_modulekit::rootfs::Content::Symlink(target) => format!("link to {target}"),
        atomos_modulekit::rootfs::Content::File(_) => text(image, path)
            .splitn(3, '\n')
            .nth(2)
            .expect("a body")
            .to_owned(),
        other => panic!("{path}: {other:?}"),
    };
    let mut paths: Vec<String> = expectations::MASKED_GENERATORS
        .iter()
        .map(|(generator, _)| format!("{}/{generator}", expectations::GENERATORS))
        .collect();
    paths.extend(
        expectations::MASKED_UNITS
            .iter()
            .map(|(unit, _)| format!("/etc/systemd/system/{unit}")),
    );
    paths.extend(expectations::CREDENTIAL_IMPORTS.iter().map(|import| {
        format!(
            "/etc/systemd/system/{}.d/{}.conf",
            import.unit,
            expectations::CREDENTIALS_DROP_IN
        )
    }));
    paths.extend(expectations::VARLINK_FOR_ROOT.iter().map(|socket| {
        format!(
            "/etc/systemd/system/{}.d/{}.conf",
            socket.unit,
            expectations::VARLINK_DROP_IN
        )
    }));
    paths
        .into_iter()
        .map(|path| {
            let there = laid(&path);
            (path, there)
        })
        .collect()
}

#[test]
fn every_image_takes_nothing_of_systemd_s_from_outside_it_but_what_atomos_reads() {
    // The units of systemd's credentials and the debug shell closed on every
    // image, with or without a network of its own (decision 0337).
    for image in [
        build("", &Nothing),
        common::build_config(&provider(), &Nothing),
    ] {
        let closed = closed_to_the_outside(&image);
        assert_eq!(
            closed.len(),
            expectations::MASKED_GENERATORS.len()
                + expectations::MASKED_UNITS.len()
                + expectations::CREDENTIAL_IMPORTS.len()
                + expectations::VARLINK_FOR_ROOT.len()
        );
        for (path, there) in &closed {
            let wanted = if path.ends_with(&format!("{}.conf", expectations::CREDENTIALS_DROP_IN)) {
                let import = expectations::CREDENTIAL_IMPORTS
                    .iter()
                    .find(|import| path.contains(&format!("/{}.d/", import.unit)))
                    .expect("one of the list's");
                format!(
                    "# Imports no credential the machine was handed at boot (decision 0337):\n\
                     # {}\n[Service]\nImportCredential=\n",
                    import.takes
                )
            } else if path.ends_with(&format!("{}.conf", expectations::VARLINK_DROP_IN)) {
                let socket = expectations::VARLINK_FOR_ROOT
                    .iter()
                    .find(|socket| path.contains(&format!("/{}.d/", socket.unit)))
                    .expect("one of the list's");
                format!(
                    "# Root's alone until systemd 261 (GHSA-5rm9-cc37-35gq, decision 0337);\n\
                     # {}\n[Socket]\nSocketMode=0600\n",
                    socket.given_up
                )
            } else {
                "link to /dev/null".to_owned()
            };
            assert_eq!(there, &wanted, "{path}");
        }
    }
}

#[test]
fn each_claim_of_what_comes_from_outside_is_held_by_what_the_module_lays() {
    // The two halves of one statement: every claim of decision 0337's asks
    // of a place this module lays, and each place is asked of by one.
    use atomos_config::expectations::Check;

    let claims = expectations::derive(&consumer());
    let asked = |prefix: &str| -> Vec<String> {
        claims
            .iter()
            .filter_map(|claim| claim.id.strip_prefix(prefix).map(str::to_owned))
            .collect()
    };
    assert_eq!(
        asked("hardening:generator_masked/"),
        expectations::MASKED_GENERATORS
            .iter()
            .map(|(generator, _)| (*generator).to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        asked("hardening:unit_masked/"),
        expectations::MASKED_UNITS
            .iter()
            .map(|(unit, _)| (*unit).to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        asked("hardening:credentials_refused/"),
        expectations::CREDENTIAL_IMPORTS
            .iter()
            .map(|import| import.unit.to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        asked("hardening:varlink_for_root/"),
        expectations::VARLINK_FOR_ROOT
            .iter()
            .map(|socket| socket.unit.to_owned())
            .collect::<Vec<_>>()
    );
    let image = build("", &Nothing);
    for claim in &claims {
        if let Check::SymlinkTargetEndsWith { path, suffix } = &claim.check
            && claim.id.starts_with("hardening:generator_masked/")
        {
            assert_eq!(
                image.entry(path).map(|entry| entry.content.clone()),
                Some(atomos_modulekit::rootfs::Content::Symlink(suffix.clone())),
                "{}",
                claim.id
            );
        }
    }
}

#[test]
fn ipv6_is_off_rather_than_partially_supported() {
    let settings = text(&build("", &Nothing), "/etc/sysctl.d/90-atomos.conf");
    assert!(
        settings.contains("net.ipv6.conf.all.disable_ipv6 = 1"),
        "{settings}"
    );
    assert!(
        settings.contains("net.ipv6.conf.default.disable_ipv6 = 1"),
        "{settings}"
    );
}

/// Whether a sysctl file sets `key` to `value`, read as systemd-sysctl reads
/// it: a `*` in a key stands for any one part of the name.
fn sets(settings: &str, key: &str, value: &str) -> bool {
    settings.lines().any(|line| {
        line.split_once(" = ").is_some_and(|(pattern, set)| {
            set == value
                && pattern.split('.').count() == key.split('.').count()
                && pattern
                    .split('.')
                    .zip(key.split('.'))
                    .all(|(part, name)| part == "*" || part == name)
        })
    })
}

/// Whether the claim `hardening:<rest>`, checking `check`, is one of the
/// standing promises that are not settings: that no image carries private
/// key material, that no snakeoil pair is there, that the kernel lays a
/// helper's Landlock and seccomp layers, that nothing periodic tries to
/// administer the machine, which kernel modules may load, what the kernel's
/// command line says, that every unit is held under its exposure ceiling or
/// a debt row, what `AppArmor` confines and refused, and that the resolver
/// runs under atomos's own unit. Nothing in a sysctl file could say any of
/// them; the machine is asked, the module claims have a test of their own
/// below, the command line's the delivery step's, the services' script one
/// beside the derivation, and the resolver's unit its render test and its
/// decision table.
fn no_setting_says(check: &expectations::Check, rest: &str) -> bool {
    matches!(check, expectations::Check::NoPrivateKeyMaterial { .. })
        || rest == "exposure/every_unit_held"
        || rest.starts_with("apparmor/")
        || rest == "no_snakeoil"
        || rest.starts_with("own_unit/")
        || rest == "manager_out_of_reach"
        || rest.starts_with("confinement/")
        || rest.starts_with("confined_helpers/")
        // The kernel's answer to io_uring_setup, the switch's
        // effect: its value is `hardening:io_uring`'s, held here
        // as every setting's is.
        || rest.starts_with("io_uring/")
        || rest.starts_with("not_periodic/")
        || rest.starts_with("modules/")
        || rest.starts_with("kernel/")
        || rest.starts_with("blocked/")
        || rest.starts_with("not_shipped/")
        || rest.starts_with("bluetooth/")
        // What comes from outside the image, each held to what the
        // module lays by a test of its own below.
        || rest.starts_with("generator_masked/")
        || rest.starts_with("unit_masked/")
        || rest.starts_with("credentials_refused/")
        // That networkd's two units are not in the image: dpkg's
        // filters leave them out, which apt's tests hold, by real
        // dpkg too.
        || rest.starts_with("importer_not_shipped/")
        || rest.starts_with("varlink_for_root/")
        // That no socket of sshd's is there but the ssh block's: what
        // the generator's mask is for, asked of a running machine
        // handed an ssh.listen credential, which only one shows.
        || rest == "ssh_declared_only"
}

/// No login on any console (D-20261226-1715): logind's file is what both
/// claims `hardening:consoles/*` hold the machine to -- the one read as the
/// machine has it, the other from logind, which reads it -- so `image` has
/// it as the claims say.
fn logind_is_written_to_start_no_login(image: &Rootfs, rest: &str) {
    let written = text(image, atomos_config::expectations::CONSOLES_LOGIND);
    assert!(
        written.ends_with(atomos_config::expectations::CONSOLES_LOGIND_SAYS),
        "hardening:{rest} claims logind's file, and the image says:\n{written}"
    );
}

/// Whether the image's audit answers the hardening claim `rest`, and
/// panics with the audit's reason when it refuses the image.
fn held_by_the_audit(rest: &str, image: &Rootfs) -> bool {
    let audited = match rest {
        // That every unit of root's written for the machine runs in a PID
        // namespace of its own is what the image's audit asks of the units
        // the image holds.
        "root_in_its_own_pids" => atomos_engine::audit::who_the_services_run_as(image),
        // That every stop reaches its service, likewise (measurement 0358).
        "stops_reach_their_services" => atomos_engine::audit::every_stop_reaches_its_service(image),
        _ => return false,
    };
    audited.unwrap_or_else(|error| panic!("hardening:{rest}: {}", atomos_error::said(&error)));
    true
}

#[test]
fn every_setting_the_expectations_claim_is_a_setting_something_writes() {
    // The rule this file exists for. Each hardening expectation names a
    // sysctl and a value; the image has to contain that pair, or the claim is
    // a sentence in a document.
    use atomos_config::expectations::Check;

    let machines: [fn() -> atomos_config::schema::Config; 3] = [consumer, provider, with_udisks];
    for machine in machines {
        let config = machine();
        let image = common::build_config(&config, &Nothing);
        let settings = text(&image, "/etc/sysctl.d/90-atomos.conf");

        for claim in expectations::derive(&config) {
            let Some(rest) = claim.id.strip_prefix("hardening:") else {
                continue;
            };
            // A daemon of Debian's confined, and running: what says so is the
            // drop-in, which `tests/hardened.rs` holds against systemd's own
            // measure of it.
            if let Some(unit) = rest
                .strip_prefix("confined/")
                .or_else(|| rest.strip_prefix("running/"))
            {
                // Except the keyring, atomos's own: the build writes its unit,
                // confinement and all, with the vault, and no module does --
                // `atomos-engine`'s build holds it to the same ceiling.
                if unit == "atomos-keyring.service" {
                    continue;
                }
                // A unit of atomos's own the unit module writes carries the
                // baseline in itself, as `atomos-ingress.service` does.
                let own = image
                    .read(&format!("/etc/systemd/system/{unit}"))
                    .is_some_and(|unit| {
                        String::from_utf8_lossy(unit)
                            .contains("\n# Decided by atomos, not by the service (§12).\n")
                    });
                assert!(
                    own || image.exists(&format!(
                        "/etc/systemd/system/{unit}.d/90-atomos-hardening.conf"
                    )),
                    "hardening:{rest} claims {unit} is confined, and nothing confines it"
                );
                continue;
            }
            // Some of the standing promises are not settings: that no image
            // carries private key material, that no snakeoil pair is there,
            // that the kernel lays a helper's Landlock and seccomp layers,
            // that nothing periodic tries to administer the machine, which kernel modules may load, what the
            // kernel's command line says, that it gives no Bluetooth socket
            // and drives no Bluetooth controller, that every unit is held under its
            // exposure ceiling or a debt row, what AppArmor confines and
            // refused, that the resolver runs under atomos's own unit, and
            // that no unit of root's with a local socket reaches the manager
            // (from inside its own confinement, which the unit module's own
            // tests hold it to). Nothing in a sysctl file could say any of
            // them; the machine is asked, the module claims have a test of
            // their own below, the command line's the delivery step's, the
            // services' script one beside the derivation, and the resolver's
            // unit its render test and its decision table.
            if held_by_the_audit(rest, &image) {
                continue;
            }
            if no_setting_says(&claim.check, rest) {
                continue;
            }
            if rest.starts_with("consoles/") {
                logind_is_written_to_start_no_login(&image, rest);
                continue;
            }
            // UDF, read-only (Q-636): udisks's file is what the claim holds
            // it to, as the machine reads it, and the blocklist leaves UDF
            // out, so that the kernel loads it at all.
            if let Check::FileEquals { path, content } = &claim.check {
                let written = text(&image, path);
                assert_eq!(written.trim(), content, "hardening:{rest} claims {path}");
                continue;
            }
            if rest == "filesystems/udf_read_only" {
                assert!(
                    !atomos_config::expectations::blocklist::blocked(
                        &atomos_kernel_modules::Name::new("udf")
                    ),
                    "hardening:{rest} claims UDF mounts, and the blocklist refuses it"
                );
                continue;
            }
            let Check::KernelSetting {
                name,
                value,
                held: true,
            } = &claim.check
            else {
                panic!("{} is not a kernel setting's claim any more", claim.id);
            };
            // Every interface's value too, by the line with its `*`.
            assert!(
                sets(&settings, name, value),
                "hardening:{rest} claims {name} is {value}, and the image does not say so:\n\
                 {settings}"
            );
        }
    }
}

/// Verifies: REQ-SEC-234. Technique: partition. Oracle: specification.
#[test]
fn every_setting_the_module_writes_is_one_the_running_machine_is_asked_for() {
    // Requirement (archreview-r5 R5-6; decision 0275 Context, the sysctl
    // table written twice): the module writes no kernel setting that no
    // claim asks the running machine for -- the half the test above leaves
    // open, which let `net.ipv4.conf.default.accept_source_route` be written
    // and never asked. Technique: partition over the two roles, which differ
    // in the one setting the configuration decides. Oracle: the one table
    // (`kernel_settings`), which the file is to be exactly, line for line,
    // and each row's own claims, found among those derived by their id and
    // asking the kernel for the row's key.
    use atomos_config::expectations::{
        Check, KERNEL_SETTINGS_FILE, KernelSetting, kernel_settings, kernel_settings_file,
    };

    for (config, forwards) in [(consumer(), false), (provider(), true)] {
        let image = common::build_config(&config, &Nothing);
        let written = text(&image, KERNEL_SETTINGS_FILE);
        let settings: Vec<&str> = written
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(
            settings,
            kernel_settings_file(forwards).lines().collect::<Vec<_>>()
        );

        let claims = expectations::derive(&config);
        // The kernel asked for the setting by its name, or every one a `*`
        // matches, as the test daemon reads it.
        let asks = |id: &str, setting: &str| {
            claims.iter().any(|claim| {
                claim.id == id
                    && matches!(
                        &claim.check,
                        Check::KernelSetting { name, .. } if name == setting
                    )
            })
        };
        for setting in kernel_settings(forwards) {
            match setting {
                KernelSetting::Held { facet, key, value } => {
                    assert!(
                        asks(&format!("hardening:{facet}"), key),
                        "{key} = {value} is written and not asked for"
                    );
                }
                KernelSetting::OffEverywhere { facet, switch } => {
                    assert!(
                        asks(
                            &format!("hardening:{facet}"),
                            &format!("net.ipv4.conf.all.{switch}")
                        ),
                        "{switch} is written off and not asked of `all`"
                    );
                    assert!(
                        asks(
                            &format!("hardening:{facet}/everywhere"),
                            &format!("net.ipv4.conf.*.{switch}")
                        ),
                        "{switch} is written off and not asked of every interface"
                    );
                }
            }
        }
    }
}

#[test]
fn a_crash_is_handed_to_bin_false_and_the_module_installs_no_package() {
    // Requirement: a program that crashes leaves no copy of its memory
    // (§12d), and nothing it held is written anywhere by a handler: the
    // kernel hands every crash to `/bin/false` until atomos's own handler
    // (00-crashsecrets2) -- systemd-coredump writes a crashed program's
    // environment and arguments into the journal (measurement 0410; the
    // coordinator's ruling of 2026-12-27). Nor does the module install a
    // package to read a setting back: the test daemon reads `/proc/sys`
    // itself (M4.133). Technique: a machine of each role. Oracle: the
    // module's planned step, and the settings it writes.
    let registry = atomos_modules::registry().expect("it registers");
    for config in [consumer(), provider()] {
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        for planned in plan::steps_of(&plan, atomos_modules::hardening::ID) {
            assert!(
                planned.step.installs.is_empty(),
                "{}: {:?}",
                planned.step.summary,
                planned.step.installs
            );
        }
        let settings = text(
            &common::build_config(&config, &Nothing),
            "/etc/sysctl.d/90-atomos.conf",
        );
        assert!(
            sets(&settings, "kernel.core_pattern", "|/bin/false")
                && sets(&settings, "fs.suid_dumpable", "0"),
            "{settings}"
        );
    }
}

// --- what the role decides ---------------------------------------------

#[test]
fn a_machine_that_runs_a_network_forwards_and_one_that_joins_does_not() {
    // The one setting the configuration decides, and it decides it without a
    // field: a consumer-only machine that forwards is a router nobody asked
    // for, and nothing on its own network would notice.
    assert!(
        text(
            &common::build_config(&provider(), &Nothing),
            "/etc/sysctl.d/90-atomos.conf"
        )
        .contains("net.ipv4.ip_forward = 1")
    );
    assert!(
        text(
            &common::build_config(&consumer(), &Nothing),
            "/etc/sysctl.d/90-atomos.conf"
        )
        .contains("net.ipv4.ip_forward = 0"),
        "and it says so rather than leaving the line out"
    );
}

#[test]
fn the_step_says_which_of_the_two_it_is() {
    let config = provider();
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let steps = plan::steps_of(&plan, atomos_modules::hardening::ID);
    assert_eq!(steps.len(), 1);
    assert_eq!(
        steps[0].step.summary,
        "Harden kernel settings, and enable IP forwarding"
    );
}

// --- which modules may load ------------------------------------------

#[test]
fn module_loading_is_not_locked_any_more() {
    // Given up on purpose (§12, Q-064): a locked kernel is one in which a
    // device plugged in after boot silently does nothing. Neither the setting
    // nor the unit that used to apply it may come back by accident.
    let image = build("", &Nothing);
    let settings = text(&image, "/etc/sysctl.d/90-atomos.conf");
    assert!(!settings.contains("modules_disabled"), "{settings}");
    assert!(!image.exists("/etc/systemd/system/atomos-seal-kernel.service"));
    assert!(
        !image.exists("/etc/systemd/system/multi-user.target.wants/atomos-seal-kernel.service")
    );
}

#[test]
fn what_the_owner_named_is_blocked_and_what_the_owner_kept_is_not() {
    // The categories are the owner's (Q-064), and so are the three
    // exceptions: squashfs, because the image is one, Thunderbolt, because
    // docks and displays use it, and UDF, mounted read-only (Q-636).
    let every: Vec<&str> = atomos_config::expectations::blocklist::names().collect();
    for named in [
        "dccp",
        "sctp",
        "rds",
        "tipc",
        "firewire-core",
        "cramfs",
        "freevxfs",
        "jffs2",
        "hfs",
        "hfsplus",
        "gfs2",
        "vivid",
        // Q-074: the rest of the exotic filesystems.
        "adfs",
        "affs",
        "befs",
        "bfs",
        "efs",
        "hpfs",
        "minix",
        "nilfs2",
        "omfs",
        "qnx4",
        "qnx6",
        "romfs",
        "sysv",
        "ufs",
        // The iSCSI initiator, the workaround GHSA-m8q3-73v4-wvg7 gives
        // until systemd 261, and every adapter that needs it.
        "scsi_transport_iscsi",
        "libiscsi",
        "libiscsi_tcp",
        "iscsi_tcp",
        "libcxgbi",
        "cxgb3i",
        "cxgb4i",
        "bnx2i",
        "qedi",
        "be2iscsi",
        "qla4xxx",
        "ib_iser",
    ] {
        assert!(every.contains(&named), "{named} is not blocked");
    }
    // And what the owner kept open, because each is also how a real device
    // talks (Q-074): blocking them is the silent hardware failure §12 rules out.
    for hardware in [
        "can",
        "can-raw",
        "atm",
        "ieee802154",
        "6lowpan",
        "nfc",
        "phonet",
        "l2tp_core",
        "qrtr",
    ] {
        assert!(
            !every.contains(&hardware),
            "{hardware} is a device class somebody plugs in"
        );
    }
    for kept in [
        "squashfs",
        // DVDs, Blu-ray discs and Windows' installation media, mounted
        // read-only (Q-636), and the two modules it needs.
        "udf",
        "cdrom",
        "crc-itu-t",
        "thunderbolt",
        "overlay",
        "loop",
        "llc",
        "bridge",
        "8021q",
    ] {
        assert!(
            !every.contains(&kept),
            "{kept} must stay loadable: the image, the overlay and the network need it"
        );
    }
}

#[test]
fn bluetooth_is_blocked_and_the_wi_fi_of_the_combined_chips_is_not() {
    // Decision 0406: the stack, what is built on it, every controller's
    // driver, and Redpine's Wi-Fi, built to need the stack; and the Wi-Fi
    // of the other combined chips, whose drivers need nothing of
    // Bluetooth's, with what the stack needs beside others.
    let every: Vec<&str> = atomos_config::expectations::blocklist::names().collect();
    for named in [
        "bluetooth",
        "rfcomm",
        "bnep",
        "hidp",
        "btusb",
        "btintel",
        "btrtl",
        "btmtk",
        "btqca",
        "hci_uart",
        "hci_vhci",
        "rsi_91x",
        "rsi_usb",
    ] {
        assert!(every.contains(&named), "{named} is not blocked");
    }
    for wifi in [
        "iwlwifi",
        "iwlmvm",
        "rtw88_8822ce",
        "rtw89_8852be",
        "mt7921e",
        "ath11k_pci",
        "brcmfmac",
        "rfkill",
        "ecdh_generic",
    ] {
        assert!(
            !every.contains(&wifi),
            "{wifi} must stay loadable: Wi-Fi and the radios' switch need it"
        );
    }
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let Err(error) = atomos_modules::hardening::Hardening.run(
        &Step::new(
            atomos_modules::hardening::ID,
            "harden the kernel",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a step with no forwarding answer should be refused");
    };
    assert!(
        error.to_string().contains("forwarding answer is not there"),
        "{}",
        atomos_error::said(&error)
    );

    // And one that says whether the machine forwards, and not whether
    // udisks is there to read its mount options.
    let Err(error) = atomos_modules::hardening::Hardening.run(
        &Step::new(
            atomos_modules::hardening::ID,
            "harden the kernel",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("forwards", "false"),
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a step with no udisks answer should be refused");
    };
    assert!(
        error.to_string().contains("udisks answer"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_forwarding_answer_neither_true_nor_false_is_refused_rather_than_read_as_either() {
    // Requirement (§12; REQ-SEC-234): the one setting the configuration
    // decides is written from the planner's answer as it is, never guessed:
    // an answer that is neither `true` nor `false` writes no file. Technique:
    // boundary of the answer's two words. Oracle: the module's contract (Q-230).
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let Err(error) = atomos_modules::hardening::Hardening.run(
        &Step::new(
            atomos_modules::hardening::ID,
            "harden the kernel",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("forwards", "yes".to_owned()),
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a forwarding answer of \"yes\" should be refused");
    };
    assert!(
        error
            .to_string()
            .contains("forwarding answer is \"yes\", neither true nor false"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!image.exists(atomos_config::expectations::KERNEL_SETTINGS_FILE));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_tree_that_refuses_the_write_says_which_file() {
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut blocked = Rootfs::new();
    blocked
        .undergo(
            &[],
            vec![(
                "etc".to_owned(),
                atomos_modulekit::rootfs::Entry::symlink("usr/etc"),
            )],
        )
        .expect("laid as a package lays it");

    let Err(error) = atomos_modules::hardening::Hardening.run(
        &Step::new(
            atomos_modules::hardening::ID,
            "harden the kernel",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("forwards", "false")
        .with("udisks", "false"),
        &mut Build {
            image: &mut blocked,
            sources: &common::nothing_to_read(),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("nothing can be written through a link");
    };
    assert!(
        error.to_string().contains("sysctl.d"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_generator_whose_mask_cannot_be_linked_is_refused_saying_which_and_why() {
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    // Where the mask of systemd's ssh generator goes, a directory: the step
    // names the generator and why it is masked, never masks half.
    let mut image = common::image();
    image
        .directory(
            "/etc/systemd/system-generators/systemd-ssh-generator",
            0o755,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("a directory");
    let Err(error) = atomos_modules::hardening::Hardening.run(
        &Step::new(
            atomos_modules::hardening::ID,
            "harden the kernel",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("forwards", "false")
        .with("udisks", "false"),
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a link cannot replace a directory");
    };
    let said = atomos_error::said(&error);
    assert!(
        said.contains(
            "masking /etc/systemd/system-generators/systemd-ssh-generator, which binds sshd to \
             vsock and local sockets the ssh block does not declare"
        ),
        "{said}"
    );
}

// --- UDF, mounted read-only through udisks ---------------------------------

/// udisks 2.10.1's built-in options, `data/builtin_mount_options.conf` of
/// its source as Debian 13 builds it, word for word: the level the file
/// laid here overrides.
const UDISKS_BUILT_IN: &str = "\
[defaults]
allow=exec,noexec,nodev,nosuid,atime,noatime,nodiratime,relatime,strictatime,lazytime,ro,rw,sync,dirsync,noload,acl,nosymfollow

vfat_defaults=uid=$UID,gid=$GID,shortname=mixed,utf8=1,showexec,flush
vfat_allow=uid=$UID,gid=$GID,flush,utf8,shortname,umask,dmask,fmask,codepage,iocharset,usefree,showexec

exfat_defaults=uid=$UID,gid=$GID,iocharset=utf8,errors=remount-ro
exfat_allow=uid=$UID,gid=$GID,dmask,errors,fmask,iocharset,namecase,umask

ntfs:ntfs_defaults=uid=$UID,gid=$GID,windows_names
ntfs:ntfs_allow=uid=$UID,gid=$GID,umask,dmask,fmask,locale,norecover,ignore_case,windows_names,compression,nocompression,big_writes

ntfs:ntfs3_defaults=uid=$UID,gid=$GID
ntfs:ntfs3_allow=uid=$UID,gid=$GID,umask,dmask,fmask,iocharset,discard,nodiscard,sparse,nosparse,hidden,nohidden,sys_immutable,nosys_immutable,showmeta,noshowmeta,prealloc,noprealloc,hide_dot_files,nohide_dot_files,windows_names,nocase,case

ntfs_drivers=ntfs3,ntfs

iso9660_defaults=uid=$UID,gid=$GID,iocharset=utf8,mode=0400,dmode=0500
iso9660_allow=uid=$UID,gid=$GID,norock,nojoliet,iocharset,mode,dmode

udf_defaults=uid=$UID,gid=$GID,iocharset=utf8
udf_allow=uid=$UID,gid=$GID,iocharset,utf8,umask,mode,dmode,unhide,undelete

hfsplus_defaults=uid=$UID,gid=$GID,nls=utf8
hfsplus_allow=uid=$UID,gid=$GID,creator,type,umask,session,part,decompose,nodecompose,force,nls

btrfs_allow=compress,compress-force,datacow,nodatacow,datasum,nodatasum,autodefrag,noautodefrag,degraded,device,discard,nodiscard,subvol,subvolid,space_cache

f2fs_allow=discard,nodiscard,compress_algorithm,compress_log_size,compress_extension,alloc_mode

xfs_allow=discard,nodiscard,inode32,largeio,wsync

reiserfs_allow=hashed_relocation,no_unhashed_relocation,noborder,notail

ext2_defaults=errors=remount-ro
ext2_allow=errors=remount-ro

ext3_defaults=errors=remount-ro
ext3_allow=errors=remount-ro

ext4_defaults=errors=remount-ro
ext4_allow=errors=remount-ro
";

/// One level of udisks's options, its `[defaults]` group: each filesystem's
/// key -- `udf`, `ntfs:ntfs3`, or `defaults` for every filesystem's -- with
/// its `allow` and its `defaults` where the level says them.
#[derive(Debug, Default)]
struct Level {
    allow: std::collections::BTreeMap<String, Vec<String>>,
    defaults: std::collections::BTreeMap<String, Vec<String>>,
}

/// A level as udisks reads it (`udiskslinuxmountoptions.c`, 2.10.1): an INI
/// file of `[defaults]` alone here, a key `allow` or `defaults` for every
/// filesystem and `<filesystem>_allow` or `<filesystem>_defaults` for one;
/// `_drivers` names drivers and no option. A key said twice, which udisks
/// warns of and takes the last of, fails here.
fn level(text: &str) -> Level {
    let mut level = Level::default();
    let mut groups = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(group) = line.strip_prefix('[') {
            groups.push(group.trim_end_matches(']').to_owned());
            continue;
        }
        let (key, value) = line.split_once('=').expect("a key and its value");
        let options: Vec<String> = value
            .split(',')
            .filter(|option| !option.is_empty())
            .map(str::to_owned)
            .collect();
        let (set, filesystem) = if let Some(filesystem) = key.strip_suffix("_allow") {
            (&mut level.allow, filesystem)
        } else if let Some(filesystem) = key.strip_suffix("_defaults") {
            (&mut level.defaults, filesystem)
        } else if key == "allow" {
            (&mut level.allow, "defaults")
        } else if key == "defaults" {
            (&mut level.defaults, "defaults")
        } else {
            assert!(key.ends_with("_drivers"), "a key udisks ignores: {key}");
            continue;
        };
        assert!(
            set.insert(filesystem.to_owned(), options).is_none(),
            "{key} said twice"
        );
    }
    assert_eq!(groups, ["defaults"], "one group, udisks's common one");
    level
}

/// What udisks lets a filesystem's mount have and gives it unasked, with the
/// file laid here over its own: each set of a level replaces the one below
/// it, and then every filesystem's sets are merged into this one's, in that
/// order (`compute_mount_options_for_fs_type`).
fn computed(laid: &Level, built_in: &Level, filesystem: &str) -> (Vec<String>, Vec<String>) {
    let set = |of: fn(&Level) -> &std::collections::BTreeMap<String, Vec<String>>, key: &str| {
        of(laid)
            .get(key)
            .or_else(|| of(built_in).get(key))
            .cloned()
            .unwrap_or_default()
    };
    let merged = |of: fn(&Level) -> &std::collections::BTreeMap<String, Vec<String>>| {
        let mut options = set(of, filesystem);
        for option in set(of, "defaults") {
            if !options.contains(&option) {
                options.push(option);
            }
        }
        options
    };
    (
        merged(|level| &level.allow),
        merged(|level| &level.defaults),
    )
}

/// Whether udisks lets a mount have `option` (`is_mount_option_allowed`):
/// the very `name=value` allowed, a value the caller's own where `name=$UID`
/// or `name=$GID` is, or the name allowed with any value.
fn allowed(allow: &[String], option: &str) -> bool {
    let name = option.split_once('=').map_or(option, |(name, _)| name);
    allow.iter().any(|allowed| {
        allowed == option
            || allowed == name
            || allowed == &format!("{name}=")
            || allowed == &format!("{name}=$UID")
            || allowed == &format!("{name}=$GID")
    })
}

/// A machine whose configuration installs udisks.
const WITH_UDISKS: &str = "packages:\n  - udisks2\n";

#[test]
fn udisks_s_mount_options_are_laid_where_its_package_is_declared_and_nowhere_else() {
    // The file goes with its one reader: a machine whose `packages` name
    // udisks gets it whole, and one that installs no udisks carries no file
    // only udisks reads (decision 0203). The claim follows the same
    // declaration, so each machine's image holds what its claims say.
    let path = atomos_config::expectations::UDISKS_MOUNT_OPTIONS;
    for (source, laid) in [
        ("", false),
        ("packages:\n  - vim\n", false),
        (WITH_UDISKS, true),
        ("packages:\n  - vim\n  - udisks2\n", true),
    ] {
        let config = common::alone(source);
        let image = common::build_config(&config, &Nothing);
        assert_eq!(image.exists(path), laid, "{source:?}");
        let claimed = expectations::derive(&config)
            .into_iter()
            .any(|claim| claim.id == "hardening:filesystems/udisks_udf_read_only");
        assert_eq!(claimed, laid, "{source:?}");
        // The directory udisks's package makes is not made for it either.
        assert_eq!(image.exists("/etc/udisks2"), laid, "{source:?}");
    }
}

#[test]
fn udf_is_mounted_read_only_and_every_written_filesystem_keeps_rw() {
    // The text the claim holds the machine to, as it is laid.
    let laid = text(
        &build(WITH_UDISKS, &Nothing),
        atomos_config::expectations::UDISKS_MOUNT_OPTIONS,
    );
    assert_eq!(laid, atomos_config::expectations::udisks_mount_options());
    let laid = level(&laid);
    let built_in = level(UDISKS_BUILT_IN);

    // UDF: `ro` unasked, and a caller asking for `rw` refused (Q-636) --
    // found as UDF, or found as any other filesystem and named `udf`, which
    // udisks reads as `found:udf`. Every list otherwise udisks's own UDF's.
    let udf = computed(&Level::default(), &built_in, "udf");
    let named: Vec<String> = atomos_config::expectations::UDF_SIGNATURES
        .iter()
        .map(|signature| format!("{signature}:udf"))
        .collect();
    for key in std::iter::once("udf").chain(named.iter().map(String::as_str)) {
        let (allow, defaults) = computed(&laid, &built_in, key);
        assert!(defaults.contains(&"ro".to_owned()), "{key}: {defaults:?}");
        assert!(!allowed(&allow, "rw"), "{key}: {allow:?}");
        assert!(allowed(&allow, "ro"), "{key}: {allow:?}");
        for option in &defaults {
            assert!(
                allowed(&allow, option),
                "{key}: {option} given and not allowed"
            );
        }
        assert_eq!(
            defaults
                .iter()
                .filter(|option| *option != "ro")
                .collect::<Vec<_>>(),
            udf.1.iter().collect::<Vec<_>>(),
            "{key}"
        );
        assert_eq!(
            allow,
            udf.0
                .iter()
                .filter(|option| *option != "rw")
                .cloned()
                .collect::<Vec<_>>(),
            "{key}"
        );
    }
    // Without those lists a medium named `udf` on another signature is
    // given `[defaults]`'s alone: no `ro`, as the review found.
    let (_, bare) = computed(&Level::default(), &built_in, "vfat:udf");
    assert!(!bare.contains(&"ro".to_owned()), "{bare:?}");

    // Every filesystem udisks has its own lists for keeps them, and what it
    // gives unasked stays allowed. Each a person writes to keeps `rw` too;
    // ISO 9660, which no drive writes, and HFS+, which is blocked, lose it.
    let mut keys: Vec<&String> = built_in
        .allow
        .keys()
        .chain(built_in.defaults.keys())
        .collect();
    keys.sort();
    keys.dedup();
    for key in keys {
        let (before, before_defaults) = computed(&Level::default(), &built_in, key);
        let (after, after_defaults) = computed(&laid, &built_in, key);
        for option in &after_defaults {
            assert!(
                allowed(&after, option),
                "{key}: {option} given and not allowed"
            );
        }
        if key == "udf" || key == "defaults" {
            continue;
        }
        assert_eq!(after_defaults, before_defaults, "{key}");
        let written = !matches!(key.as_str(), "iso9660" | "hfsplus");
        let lost: Vec<&str> = before
            .iter()
            .filter(|option| !allowed(&after, option))
            .map(String::as_str)
            .collect();
        assert_eq!(lost, if written { vec![] } else { vec!["rw"] }, "{key}");
        assert_eq!(allowed(&after, "rw"), written, "{key}");
    }
    // The places the writable lists stand for are the built-in ones, and
    // UDF named on another signature: a list laid for a filesystem udisks
    // does not know would be read for nothing.
    for key in laid.allow.keys().chain(laid.defaults.keys()) {
        assert!(
            built_in.allow.contains_key(key)
                || built_in.defaults.contains_key(key)
                || named.contains(key),
            "{key} is no filesystem udisks has lists for"
        );
    }
    // HFS+ stays blocked, and FireWire audio too.
    let blocked = |name: &str| {
        atomos_config::expectations::blocklist::blocked(&atomos_kernel_modules::Name::new(name))
    };
    assert!(blocked("hfsplus"));
    assert!(blocked("snd-firewire-lib"));
    assert!(!blocked("udf"));
}

#[test]
fn udf_is_laid_under_every_signature_libblkid_finds_a_filesystem_as() {
    // The signatures are libblkid's, in udisks's lower case, `udf` not
    // among them -- and every filesystem udisks has lists of is one.
    let built_in = level(UDISKS_BUILT_IN);
    let signatures = atomos_config::expectations::UDF_SIGNATURES;
    assert_eq!(signatures.len(), 46);
    assert!(
        signatures.windows(2).all(|pair| pair[0] < pair[1]),
        "{signatures:?}"
    );
    assert!(
        signatures
            .iter()
            .all(|signature| *signature == signature.to_lowercase() && *signature != "udf"),
        "{signatures:?}"
    );
    for key in built_in.allow.keys().chain(built_in.defaults.keys()) {
        let found = key.split(':').next().unwrap_or(key);
        assert!(
            found == "defaults" || found == "udf" || signatures.contains(&found),
            "{found}"
        );
    }
}

// --- the oracle --------------------------------------------------------

/// The blocklist, held to the Debian kernel it is for.
///
/// Two questions a test of our own cannot answer. Whether a module that
/// *depends* on a blocked one was missed -- the kernel's own `modules.dep`
/// says what depends on what, so a driver Debian adds next year that needs
/// `firewire-core` is found here rather than left half-loadable. And whether
/// a blocked module is built into the kernel, where the kernel never loads
/// it and so never refuses it by name (`module_blacklist=`) -- its own
/// `modules.builtin` says what is.
///
/// The kernel is the one every image installs: the package
/// `linux-image-amd64` depends on, from Debian's archive as a build asks
/// it, laid whole by the engine's extractor -- not installed by dpkg, whose
/// filters leave the very modules judged here out -- and its `modules.dep`
/// made by Debian's own `depmod`, pinned (decision 0077), as the package's
/// `postinst` makes it. Not the build machine's kernel: the build machines
/// run Debian's cloud kernel, which carries neither Bluetooth nor Wi-Fi
/// (the coordinator's ruling of 2026-12-27, relayed by coretech-r30).
#[test]
#[ignore = "an oracle: needs Debian's archive and the pinned depmod, and the mechanism stage runs it"]
fn debian_s_kernel_has_no_blocked_module_built_in_and_none_needs_one_unlisted() {
    let debian = common::debian::Debian::asked();
    let (_, image) = debian
        .catalogue
        .newest("linux-image-amd64", "amd64")
        .expect("linux-image-amd64 in the archive");
    let kernel = image
        .depends
        .iter()
        .flat_map(|relation| &relation.alternatives)
        .map(|alternative| alternative.name.as_str())
        .find(|name| name.starts_with("linux-image-"))
        .expect("the kernel linux-image-amd64 depends on");
    let (_, entry) = debian
        .catalogue
        .newest(kernel, "amd64")
        .expect("the kernel in the archive");
    let package = debian
        .fetch(&entry.path, entry.size)
        .unwrap_or_else(|error| panic!("{kernel}: {}", atomos_error::said(&error)));
    let mut laid = Rootfs::new();
    atomos_engine::bootstrap::extract(&mut laid, &[(kernel.to_owned(), package)])
        .unwrap_or_else(|error| panic!("{kernel}: {}", atomos_error::said(&error)));

    // Its module tree on a disk of the test's own, where depmod reads it.
    let release = kernel
        .strip_prefix("linux-image-")
        .expect("Debian names a kernel's package for its release");
    let under = format!("usr/lib/modules/{release}/");
    let base = tempfile::tempdir().expect("a directory of the test's own");
    for (path, entry) in laid.entries().range(under.clone()..) {
        if !path.starts_with(&under) {
            break;
        }
        if let atomos_modulekit::rootfs::Content::File(bytes) = &entry.content {
            let at = base.path().join(path);
            std::fs::create_dir_all(at.parent().expect("in a directory")).expect("made");
            std::fs::write(&at, bytes).expect("written");
        }
    }
    let made = atomos_testkit::run::pinned("/usr/sbin/depmod")
        .arg("-b")
        .arg(base.path())
        .args(["-m", "/usr/lib/modules", release])
        .output()
        .expect("depmod runs");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    if let Err(why) = blocklist_held_to(&base.path().join(&under)) {
        panic!("{why}");
    }
}

#[test]
fn a_kernel_that_carries_none_of_a_category_s_modules_is_refused_by_the_oracle() {
    // The oracle's breaker: a kernel with no Bluetooth module at all, as
    // Debian's cloud kernel is, judges nothing of the category, and so the
    // oracle refuses it rather than passing empty.
    let tree = tempfile::tempdir().expect("a directory of the test's own");
    std::fs::write(
        tree.path().join("modules.builtin"),
        "kernel/fs/ext4/ext4.ko\n",
    )
    .expect("written");
    std::fs::write(
        tree.path().join("modules.dep"),
        "kernel/fs/squashfs/squashfs.ko.xz:\n",
    )
    .expect("written");
    let why = blocklist_held_to(tree.path()).expect_err("a kernel the oracle judges nothing in");
    assert!(why.contains("carries no bluetooth module"), "{why}");
}

/// The oracle over the kernel module tree at `tree` -- a kernel's
/// `/usr/lib/modules/<release>`, by its own `modules.builtin` and
/// `modules.dep`, read here apart from the reader under test: why it does
/// not hold, if it does not. Refused first, a kernel that carries no
/// module of a category whose modules need others, where nothing of it
/// would be judged.
fn blocklist_held_to(tree: &std::path::Path) -> Result<(), String> {
    let blocked: Vec<String> = atomos_config::expectations::blocklist::names()
        // As Kbuild spells a name, folded here as the oracle reads the
        // kernel's own files below: independent of the reader under test.
        .map(|name| name.replace('-', "_"))
        .collect();
    let read = |file: &str| {
        std::fs::read_to_string(tree.join(file)).map_err(|error| {
            format!(
                "{}: the kernel's own {file}: {}",
                tree.display(),
                atomos_error::said(&error)
            )
        })
    };
    let name = |path: &str| {
        let file = path.rsplit('/').next().unwrap_or(path);
        file.split(".ko").next().unwrap_or(file).replace('-', "_")
    };
    let in_the_kernel: Vec<String> = read("modules.builtin")?.lines().map(name).collect();
    let graph: Vec<(String, Vec<String>)> = read("modules.dep")?
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(module, needs)| (name(module), needs.split_whitespace().map(name).collect()))
        .collect();
    if in_the_kernel.is_empty() || graph.is_empty() {
        return Err(format!(
            "{}: the kernel lists nothing built in, or no module",
            tree.display()
        ));
    }
    let carried = |module: &String| {
        in_the_kernel.contains(module) || graph.iter().any(|(listed, _)| listed == module)
    };

    // A category whose modules need others the kernel carries some of, or
    // the oracle would judge nothing of it.
    for category in atomos_config::expectations::blocklist::BLOCKED
        .iter()
        .filter(|category| !category.needing.is_empty())
    {
        let ours: Vec<String> = category
            .refused
            .iter()
            .chain(category.needing)
            .map(|name| name.replace('-', "_"))
            .collect();
        if !ours.iter().any(carried) {
            return Err(format!(
                "{}: this kernel carries no {} module: the oracle judges nothing of it",
                tree.display(),
                category.refused.first().unwrap_or(&"such")
            ));
        }
    }

    // Nothing the list names is part of the kernel: each one is a module
    // of its own or not built at all (cramfs, today), and either way the
    // kernel refuses it by name.
    let built_in: Vec<&String> = blocked
        .iter()
        .filter(|module| in_the_kernel.contains(module))
        .collect();
    if !built_in.is_empty() {
        return Err(format!(
            "built into the kernel, where nothing refuses them: {built_in:?}"
        ));
    }

    // Nothing that needs a blocked module was left out of the list.
    let missed: Vec<&String> = graph
        .iter()
        .filter(|(module, needs)| {
            !blocked.contains(module) && needs.iter().any(|need| blocked.contains(need))
        })
        .map(|(module, _)| module)
        .collect();
    if !missed.is_empty() {
        return Err(format!(
            "these need a blocked module and are not blocked themselves: {missed:?}"
        ));
    }
    // And every module a category leaves off the command line needs one it
    // refuses there, so that the kernel refuses it with that one:
    // `modules.dep` lists every module a module needs, directly or not.
    for category in atomos_config::expectations::blocklist::BLOCKED {
        let refused: Vec<String> = category
            .refused
            .iter()
            .map(|name| name.replace('-', "_"))
            .collect();
        for needing in category.needing {
            let needing = needing.replace('-', "_");
            // A module this kernel does not build needs nothing here.
            if let Some((_, needs)) = graph.iter().find(|(module, _)| *module == needing)
                && !needs.iter().any(|need| refused.contains(need))
            {
                return Err(format!("{needing} needs none of {refused:?}: {needs:?}"));
            }
        }
    }
    Ok(())
}

/// The stand-in image with the groups Debian's packages make as they are
/// installed, which an example's accounts join -- `kvm` and `render`,
/// `udev`'s, among them: the stand-in carries no package, and a machine
/// that joins one of these would otherwise not build in process at all.
fn with_the_packages_groups() -> Rootfs {
    let mut image = common::image();
    for (path, line) in [("/etc/group", "x:{id}:"), ("/etc/gshadow", "*::")] {
        let mut entry = image.entry(path).expect("the stand-in's").clone();
        let atomos_modulekit::rootfs::Content::File(text) = &mut entry.content else {
            panic!("{path} is a file");
        };
        for (at, name) in PACKAGES_GROUPS.iter().enumerate() {
            if !String::from_utf8_lossy(text)
                .lines()
                .any(|known| known.starts_with(&format!("{name}:")))
            {
                let id = (900 + at).to_string();
                text.extend(format!("{name}:{}\n", line.replace("{id}", &id)).bytes());
            }
        }
        image.put(path, entry).expect("written");
    }
    image
}

/// The groups [`with_the_packages_groups`] adds: what `udev`, `systemd`
/// and the desktop's packages make in a Debian image.
const PACKAGES_GROUPS: &[&str] = &[
    "kvm",
    "render",
    "input",
    "netdev",
    "plugdev",
    "systemd-journal",
    "lpadmin",
    "scanner",
    "sgx",
    "tss",
];

/// Verifies: STD-SEC-32, STD-SEC-34. Technique: exhaustive. Oracle: reference
/// (`expectations::holding`, the classification the running machine's claim embeds).
///
/// CONTRIBUTING sections 12b and 12e: no unit atomos writes is left without an
/// exposure ceiling unnoticed -- the half of
/// `hardening:exposure/every_unit_held` the build already knows, before
/// any machine runs. The cases: every example's every machine (the whole
/// population the project ships as a reference); decided by
/// `expectations::holding`, the classification the running
/// machine's claim embeds -- a unit atomos's modules write under
/// `/etc/systemd/system`, a file and no template, is under a ceiling,
/// run as shipped for its reason, or a debt row of `UNHELD`.
#[test]
fn every_unit_an_example_s_modules_write_is_held_by_its_ceiling_or_a_debt_row() {
    let machines = common::every_example_machine();
    assert!(machines.len() >= 9, "{machines:?}");
    let mut unheld = Vec::new();
    for machine in &machines {
        let (config, image) = common::example_in(machine, with_the_packages_groups());
        for (path, entry) in image.entries() {
            let Some(unit) = path.strip_prefix("etc/systemd/system/") else {
                continue;
            };
            if unit.contains('/')
                || !unit.ends_with(".service")
                || unit.ends_with("@.service")
                || !matches!(entry.content, atomos_modulekit::rootfs::Content::File(_))
            {
                continue;
            }
            match expectations::holding(&config, unit) {
                expectations::UnitHolding::Nothing => unheld.push(format!("{machine}: {unit}")),
                expectations::UnitHolding::Unheld(_)
                | expectations::UnitHolding::Ceiling(_)
                | expectations::UnitHolding::Excepted(_)
                | expectations::UnitHolding::AsShipped(_) => {}
            }
        }
    }
    assert!(
        unheld.is_empty(),
        "held by no exposure ceiling and no debt row:\n{}",
        unheld.join("\n")
    );
}

/// Verifies: REQ-CI-620. Technique: exhaustive. Oracle: relation. Every
/// example's every machine, each unit as systemd reads it before and after
/// a measured image's files are laid over it
/// (`deliver::measurement_laid_over`): the
/// same units are in a mount namespace of their own, so that measuring a
/// machine gives no unit one -- in which systemd would hide every other
/// unit's credentials -- and takes none away.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_measured_image_of_every_example_machine_keeps_each_unit_s_mount_namespace_as_it_is() {
    use atomos_engine::{deliver, measured};
    use atomos_image::initramfs::Content;
    use atomos_modulekit::rootfs::Entry;

    let (mut namespaced, mut opened) = (0, 0);
    for machine in &common::every_example_machine() {
        let (_, image) = common::example_in(machine, with_the_packages_groups());
        let before = measured::in_a_mount_namespace(&image);
        let mut laid = Rootfs::seeded(image.entries().clone()).expect("the image's tree");
        // Laid over the tree as the measured image's layer lays them, past
        // the tree's writers: systemd's directories are the layer's to fill.
        let measurement: Vec<(String, Entry)> = deliver::measurement_laid_over(&image)
            .into_iter()
            .map(|(path, mode, content)| {
                opened += usize::from(path.ends_with("/atomos-measurement-share.conf"));
                let entry = match content {
                    Content::File(bytes) => Entry::file(bytes, mode),
                    Content::Symlink(to) => Entry::symlink(to),
                    Content::Directory => panic!("{path}: a measured image lays no directory"),
                };
                (path.trim_start_matches('/').to_owned(), entry)
            })
            .collect();
        laid.undergo(&[], measurement).expect("a path of systemd's");
        assert_eq!(measured::in_a_mount_namespace(&laid), before, "{machine}");
        namespaced += before.len();
    }
    // Not vacuous: the examples' units have sandboxes of their own, and the
    // share is opened to atomos's among them.
    assert!(namespaced > 0 && opened > 0, "{namespaced} {opened}");
}

/// Verifies: STD-SEC-77. Technique: exhaustive. Oracle: reference (the image audit's
/// twelfth rule, `audit::every_credential_after_its_giver`).
///
/// No unit that loads a credential from a keyring starts before the
/// keyring answers. The cases: every example's every machine, as above;
/// decided by the image audit's twelfth rule, which every build
/// asks of the finished image -- asked here of what the modules wrote,
/// so that a module that forgets the order is caught by its own tests.
#[test]
fn every_unit_an_example_s_modules_write_is_ordered_after_what_gives_it_a_credential() {
    for machine in &common::every_example_machine() {
        let (_, image) = common::example_in(machine, with_the_packages_groups());
        atomos_engine::audit::every_credential_after_its_giver(&image)
            .unwrap_or_else(|error| panic!("{machine}: {}", atomos_error::said(&error)));
    }
}

/// Requirement: no unit takes a credential by its name but the keyring's
/// `atomos.vault` (decision 0337, roadmap M5.244), and no machine's image
/// carries the unit the claim `updates:quorum_uncredentialed` reads the
/// etcd credentials in, which a test image's check lays under `/run` for
/// its length alone. Technique: every example's every machine, as above.
/// Oracle: the image audit's rule
/// `audit::no_credential_by_name_but_the_vault`, which every build asks of
/// the finished image -- asked here of what the modules wrote -- and the
/// copy's name, absent.
#[test]
fn every_unit_an_example_s_modules_write_loads_each_credential_by_its_path() {
    let asked = atomos_config::schema::update::CREDENTIALS_ASKED;
    for machine in &common::every_example_machine() {
        let (_, image) = common::example_in(machine, with_the_packages_groups());
        atomos_engine::audit::no_credential_by_name_but_the_vault(&image)
            .unwrap_or_else(|error| panic!("{machine}: {}", atomos_error::said(&error)));
        for directory in ["/etc/systemd/system", "/usr/lib/systemd/system"] {
            assert!(
                !image.exists(&format!("{directory}/{asked}")),
                "{machine}: {directory}/{asked}"
            );
        }
    }
}

#[test]
fn no_person_is_granted_a_graphics_card_and_udev_reads_the_rule() {
    // The text the claim holds the machine to, as it is laid (decision
    // 0293, rule 1).
    let laid = text(
        &build("", &Nothing),
        atomos_config::expectations::GRAPHICS_DEVICE_RULES,
    );
    assert_eq!(laid, atomos_config::expectations::graphics_device_rules());
    // One rule: the primary nodes' tag taken back, the render nodes' left
    // as Debian's 70-uaccess.rules sets it.
    let rules: Vec<&str> = laid
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .collect();
    assert_eq!(
        rules,
        [r#"SUBSYSTEM=="drm", KERNEL=="card[0-9]*", TAG-="uaccess""#]
    );
    // Read between the rule that tags the cards and the one that grants
    // the tag: udev reads its rules in the order of their names.
    let name = std::path::Path::new(atomos_config::expectations::GRAPHICS_DEVICE_RULES)
        .file_name()
        .and_then(|name| name.to_str())
        .expect("a file name");
    assert!(
        "70-uaccess.rules" < name && name < "73-seat-late.rules",
        "{name}"
    );
    // And udev's own reader takes it whole.
    let directory = tempfile::Builder::new()
        .prefix("atomos-udev-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let file = directory.path().join(name);
    std::fs::write(&file, &laid).expect("the rule for udev to read");
    let verified = atomos_testkit::run::command("/usr/bin/udevadm")
        .args(["verify", "--resolve-names=never"])
        .arg(&file)
        .output()
        .expect("udevadm runs");
    assert!(
        verified.status.success(),
        "{}{}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );
}

// --- new hardware at a locked machine ----------------------------------

/// Verifies: REQ-PERIPHERAL-20, REQ-PERIPHERAL-132, decision 0310 ("The unit"; "The service
/// dies"), the coordinator's rulings of 2026-12-24 03:21 and 10:05 and of 2026-12-26 on train P.
/// Technique: equivalence partitioning -- a machine nobody sits at and one with a person's session.
/// Oracle: the decision's list of what the unit is: started where the kernel holds new USB devices,
/// in a network namespace of its own, root with no capability and no device, the readiness's socket
/// alone of `/run` -- the system bus and systemd's user database out of its reach (roadmap M4.176)
/// --, seated in the relay's group, which systemd names as it starts it, kept out of the
/// out-of-memory killer's reach, its runtime directory kept until the machine stops, started again
/// at once and, failed for good, the unit that opens every gate.
#[test]
fn every_image_carries_the_admission_service_started_where_the_kernel_holds_new_devices() {
    let unit_at = |image: &Rootfs, name: &str| text(image, &format!("/etc/systemd/system/{name}"));
    let server = build("", &Nothing);
    let desk = build(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n",
        &common::sandboxes::Recording::default(),
    );
    for (image, start, group) in [
        (
            &server,
            "ExecStart=/usr/lib/atomos/atomos-hotplug serve\n",
            "Group=root\n",
        ),
        (
            &desk,
            "ExecStart=/usr/lib/atomos/atomos-hotplug serve --seat seat0\n",
            "Group=atomos-hotplug-relay\n",
        ),
    ] {
        let unit = unit_at(image, "atomos-hotplug.service");
        for wanted in [
            start,
            "ConditionKernelCommandLine=usbcore.authorized_default=0\n",
            "OnFailure=atomos-hotplug-open.service\n",
            "Before=systemd-user-sessions.service\n",
            "Type=notify\n",
            "Restart=always\n",
            "User=root\n",
            group,
            "PrivatePIDs=yes\n",
            "RuntimeDirectory=atomos-hotplug\n",
            "RuntimeDirectoryPreserve=yes\n",
            "RuntimeDirectoryMode=0700\n",
            "ReadWritePaths=/sys/devices /sys/bus/usb/drivers_probe\n",
            "TemporaryFileSystem=/run\n",
            "OOMScoreAdjust=-1000\n",
            "RestrictAddressFamilies=AF_UNIX AF_NETLINK\n",
            "PrivateNetwork=yes\n",
            "CapabilityBoundingSet=\n",
            "PrivateDevices=yes\n",
        ] {
            assert!(unit.contains(wanted), "{wanted:?} in:\n{unit}");
        }
        let shown: Vec<&str> = unit
            .lines()
            .filter(|line| line.starts_with("BindReadOnlyPaths="))
            .collect();
        // Of the machine's `/run`, systemd's readiness socket alone, shown
        // by the unit's kind.
        assert_eq!(shown, ["BindReadOnlyPaths=/run/systemd/notify"], "{unit}");
        let opening = unit_at(image, "atomos-hotplug-open.service");
        for wanted in [
            "ExecStart=/usr/lib/atomos/atomos-hotplug open\n",
            "ConditionKernelCommandLine=usbcore.authorized_default=0\n",
            "Type=oneshot\n",
            "ReadWritePaths=/sys/devices /sys/bus/usb/drivers_probe \
             /sys/module/usbcore/parameters/authorized_default\n",
            "BindReadOnlyPaths=-/run/atomos-hotplug\n",
            "StandardError=journal+console\n",
            "RestrictAddressFamilies=none\n",
            "CapabilityBoundingSet=\n",
        ] {
            assert!(opening.contains(wanted), "{wanted:?} in:\n{opening}");
        }
    }
}

/// Verifies: REQ-PERIPHERAL-132, roadmap M4.176. Technique: equivalence partitioning -- a machine
/// nobody sits at and one with a person's session. Oracle: the M4.176 brief: the relay of logind's
/// word, where a person sits at the machine alone, as an account of its own with no capability,
/// local sockets alone, the first of its own PID namespace, of `/run` what every service of an
/// account that is not root sees (the unit module shows the bus to no such unit by a list of its
/// own: the brief's narrower `/run` is not laid), started again whatever ended it.
#[test]
fn where_a_person_sits_the_relay_hears_logind_as_an_account_of_its_own() {
    let unit_at = |image: &Rootfs, name: &str| text(image, &format!("/etc/systemd/system/{name}"));
    let server = build("", &Nothing);
    let desk = build(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n",
        &common::sandboxes::Recording::default(),
    );
    // The admission service's units of each image: the relay where a
    // person sits at it alone.
    let written = |image: &Rootfs| -> Vec<String> {
        image
            .under("/etc/systemd/system")
            .into_iter()
            .filter_map(|(path, _)| path.strip_prefix("etc/systemd/system/"))
            .filter(|name| name.starts_with("atomos-hotplug") && !name.contains('/'))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(
        written(&server),
        ["atomos-hotplug-open.service", "atomos-hotplug.service"]
    );
    assert_eq!(
        written(&desk),
        [
            "atomos-hotplug-open.service",
            "atomos-hotplug-relay.service",
            "atomos-hotplug-sleep.service",
            "atomos-hotplug.service"
        ]
    );
    let relay = unit_at(&desk, "atomos-hotplug-relay.service");
    for wanted in [
        "ExecStart=/usr/lib/atomos/atomos-hotplug relay --seat seat0\n",
        "ConditionKernelCommandLine=usbcore.authorized_default=0\n",
        "After=atomos-hotplug.service systemd-logind.service dbus.service\n",
        "Before=systemd-user-sessions.service\n",
        "Restart=always\n",
        "RestartSec=100ms\n",
        "RestartMaxDelaySec=5s\n",
        "User=atomos-hotplug-relay\n",
        "Group=atomos-hotplug-relay\n",
        "PrivatePIDs=yes\n",
        "RestrictAddressFamilies=AF_UNIX\n",
        "PrivateNetwork=yes\n",
        "CapabilityBoundingSet=\n",
    ] {
        assert!(relay.contains(wanted), "{wanted:?} in:\n{relay}");
    }
    // Of the machine's `/run`, what every service of an account that is
    // not root sees: no `/run` of its own, so nothing shown into one.
    assert!(!relay.contains("TemporaryFileSystem=/run\n"), "{relay}");
    assert!(
        !relay
            .lines()
            .any(|line| line.starts_with("BindReadOnlyPaths=")),
        "{relay}"
    );
    let passwd = text(&desk, "/etc/passwd");
    assert!(
        passwd
            .lines()
            .any(|line| line.starts_with("atomos-hotplug-relay:")),
        "{passwd}"
    );
}

/// Verifies: REQ-PERIPHERAL-132, decision 0310 ("The unit"), section 12b. Technique: the accounts
/// a desktop machine's build generates, every one read -- its person's and every service's. Oracle:
/// group(5), gshadow(5) and passwd(5): the relay's group, which the admission service runs in and
/// takes a peer of for the relay, holds the relay's account alone -- as its primary group, and no
/// member or administrator of it -- and its password is locked, so that nobody comes into it by
/// newgrp(1); the account is the one the configuration reserves, which no person is declared as
/// or into the group of.
#[test]
fn nobody_but_the_relay_s_account_is_in_the_relay_s_group() {
    // The account the configuration reserves is the one the service names.
    assert_eq!(
        atomos_config::expectations::RELAY_ACCOUNT,
        atomos_hardware_admission_interface::relay::ACCOUNT
    );
    let desk = build(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n",
        &common::sandboxes::Recording::default(),
    );
    let entry = |file: &str| -> Vec<String> {
        let text = text(&desk, file);
        let line = text
            .lines()
            .find(|line| line.starts_with("atomos-hotplug-relay:"))
            .unwrap_or_else(|| panic!("the relay's group in {file}:\n{text}"));
        line.split(':').map(str::to_owned).collect()
    };
    // Its password in gshadow(5) ("x" here), its members none.
    let group = entry("/etc/group");
    assert_eq!(
        (
            group.get(1).map(String::as_str),
            group.get(3).map(String::as_str)
        ),
        (Some("x"), Some("")),
        "{group:?}"
    );
    // Locked -- `!`, which no password matches, so neither newgrp(1) nor
    // sg(1) lets anybody into it --, no administrator and no member.
    let shadowed = entry("/etc/gshadow");
    assert_eq!(
        shadowed,
        ["atomos-hotplug-relay", "!", "", ""],
        "{shadowed:?}"
    );
    let gid = group.get(2).expect("its ID");
    let passwd = text(&desk, "/etc/passwd");
    let primary: Vec<&str> = passwd
        .lines()
        .filter(|line| line.split(':').nth(3) == Some(gid.as_str()))
        .filter_map(|line| line.split(':').next())
        .collect();
    assert_eq!(primary, ["atomos-hotplug-relay"], "{passwd}");
}

/// Verifies: REQ-PERIPHERAL-17, REQ-PERIPHERAL-132, roadmap M4.176. Technique: equivalence
/// partitioning -- a machine nobody sits at and one with a person's session. Oracle: the
/// coordinator's ruling of 2026-12-26 on the review's finding 1: a oneshot before `sleep.target`
/// in the relay's account that asks the service for the round of the sleep, bounded, with neither
/// root nor polkit; of `/run` the service's socket's directory alone.
#[test]
fn where_a_person_sits_the_sleep_waits_for_the_round_of_the_sleep() {
    let unit_at = |image: &Rootfs, name: &str| text(image, &format!("/etc/systemd/system/{name}"));
    let desk = build(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n",
        &common::sandboxes::Recording::default(),
    );
    let sleep = unit_at(&desk, "atomos-hotplug-sleep.service");
    for wanted in [
        "ExecStart=/usr/lib/atomos/atomos-hotplug sleep\n",
        "Type=oneshot\n",
        "ConditionKernelCommandLine=usbcore.authorized_default=0\n",
        "After=atomos-hotplug.service\n",
        "Before=sleep.target\n",
        "WantedBy=sleep.target\n",
        "X-AtomosStartedBecause=every USB device is decided before the machine sleeps, as on its \
         wake\n",
        "TimeoutStartSec=10s\n",
        "User=atomos-hotplug-relay\n",
        "PrivatePIDs=yes\n",
        "RestrictAddressFamilies=AF_UNIX\n",
        "PrivateNetwork=yes\n",
        "CapabilityBoundingSet=\n",
    ] {
        assert!(sleep.contains(wanted), "{wanted:?} in:\n{sleep}");
    }
    let shown: Vec<&str> = sleep
        .lines()
        .filter(|line| line.starts_with("BindReadOnlyPaths="))
        .collect();
    assert_eq!(
        shown,
        ["BindReadOnlyPaths=/run/atomos-hotplug/relay"],
        "{sleep}"
    );
    // A plain oneshot, inactive once it has run: the next sleep's
    // `WantedBy=` starts it again.
    assert!(!sleep.contains("RemainAfterExit="), "{sleep}");
    assert!(
        !sleep.contains("Restart=always"),
        "run once a sleep: {sleep}"
    );
}

/// Verifies: decision 0310 ("The unit"), the review of admissionport
/// (finding 4), roadmap M4.176. Requirement: the admission service, its opening and its relay are held
/// under ceilings that are their scores and the room a systemd update moving
/// a weight needs, no more -- a ceiling far above the score lets a
/// regression that adds weight pass `hardening:confined/<unit>`. Technique:
/// an oracle, systemd's own measure of each unit as the build writes it.
/// Oracle: `systemd-analyze security --offline`: each under its ceiling,
/// and no more than three tenths under it.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_admission_units_just_under_their_ceilings() {
    use expectations::{
        ADMISSION_EXPOSURE, ADMISSION_UNIT, OPENING_EXPOSURE, OPENING_UNIT, RELAY_EXPOSURE,
        RELAY_UNIT, SLEEP_EXPOSURE, SLEEP_UNIT,
    };
    let image = build(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n",
        &common::sandboxes::Recording::default(),
    );
    for (unit, ceiling) in [
        (ADMISSION_UNIT, ADMISSION_EXPOSURE),
        (OPENING_UNIT, OPENING_EXPOSURE),
        (RELAY_UNIT, RELAY_EXPOSURE),
        (SLEEP_UNIT, SLEEP_EXPOSURE),
    ] {
        let unit = format!("{unit}.service");
        let (passes, score, said) =
            common::oracle::exposure(&image, &unit, &[atomos_programs::HOTPLUG.path], ceiling);
        assert!(passes, "{unit} over {ceiling}: {score}\n{said}");
        // `... exposure level for <unit>: 1.2 OK :-)`, in tenths.
        let tenths: u32 = score
            .rsplit_once(": ")
            .and_then(|(_, level)| level.split_whitespace().next())
            .and_then(|level| level.split_once('.'))
            .and_then(|(whole, tenth)| {
                Some(whole.parse::<u32>().ok()? * 10 + tenth.parse::<u32>().ok()?)
            })
            .unwrap_or_else(|| panic!("no level in {score:?}"));
        assert!(
            ceiling - tenths <= 3,
            "{unit} scores {tenths} tenths, {ceiling} its ceiling: more room than an update needs"
        );
        eprintln!("{unit}: {score}");
    }
}
