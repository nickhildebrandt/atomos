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
        atomos_modules::hardening::MASKED_GENERATORS
            .iter()
            .all(|(generator, why)| generator.ends_with("-generator") && !why.is_empty())
    );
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

#[test]
fn every_setting_the_expectations_claim_is_a_setting_something_writes() {
    // The rule this file exists for. Each hardening expectation names a
    // sysctl and a value; the image has to contain that pair, or the claim is
    // a sentence in a document.
    use atomos_config::expectations::Check;

    for config in [consumer(), provider()] {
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
            // kernel's command line says, and that every running service is
            // confined or named. Nothing in a sysctl file could say any of
            // them; the machine is asked, the module claims have a test of
            // their own below, the command line's the delivery step's, and
            // the services' script one beside the derivation.
            // That every unit of root's written for the machine runs in a PID
            // namespace of its own is what the image's audit asks of the
            // units the image holds.
            if rest == "root_in_its_own_pids" {
                atomos_engine::audit::who_the_services_run_as(&image).unwrap_or_else(|error| {
                    panic!("hardening:{rest}: {}", atomos_journal::said(&error))
                });
                continue;
            }
            if matches!(claim.check, Check::NoPrivateKeyMaterial { .. })
                || rest == "every_daemon_confined_or_named"
                || rest == "no_snakeoil"
                || rest.starts_with("confinement/")
                || rest.starts_with("not_periodic/")
                || rest.starts_with("modules/")
                || rest.starts_with("kernel/")
                || rest.starts_with("blocked/")
                || rest.starts_with("not_shipped/")
            {
                continue;
            }
            // Every interface's value, asked of all of them at once: what says
            // so is the line for every one.
            if let Some(direction) = rest
                .strip_prefix("redirects/")
                .and_then(|rest| rest.strip_suffix("/everywhere"))
            {
                let line = format!("net.ipv4.conf.*.{direction}_redirects = 0");
                assert!(
                    settings.lines().any(|written| written == line),
                    "hardening:{rest} claims no interface has it, and the image does not say \
                     so:\n{settings}"
                );
                continue;
            }
            let Check::CommandOutputContains { argv, needle } = &claim.check else {
                panic!("{} is not a sysctl claim any more", claim.id);
            };
            let key = argv.last().expect("the setting it asks about");
            assert!(
                sets(&settings, key, needle),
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

    let steps = plan::steps_of(&plan, "hardening");
    assert_eq!(steps.len(), 1);
    assert_eq!(
        steps[0].step.summary,
        "Harden kernel settings, and enable IP forwarding"
    );
}

// --- which modules may load ------------------------------------------

/// Where the blocklist is written.
const BLOCKLIST: &str = "/etc/modprobe.d/90-atomos-blocklist.conf";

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
fn every_blocked_module_is_refused_by_name_and_by_alias() {
    // `blacklist` alone stops only loading by alias -- udev seeing a device --
    // and a name asked for directly still loads. `install ... /bin/false`
    // replaces loading with a program that fails, so both are written.
    let blocklist = text(&build("", &Nothing), BLOCKLIST);
    for (_, modules) in atomos_modules::blocklist::BLOCKED {
        for module in *modules {
            assert!(
                blocklist.contains(&format!("install {module} /bin/false\n")),
                "{module} is not refused by name:\n{blocklist}"
            );
            assert!(
                blocklist.contains(&format!("blacklist {module}\n")),
                "{module} is not refused by alias:\n{blocklist}"
            );
        }
    }
}

#[test]
fn what_the_owner_named_is_blocked_and_what_the_owner_kept_is_not() {
    // The categories are the owner's (Q-064), and so are the two exceptions:
    // squashfs, because the image is one, and Thunderbolt, because docks and
    // displays use it.
    let every: Vec<&str> = atomos_modules::blocklist::BLOCKED
        .iter()
        .flat_map(|(_, modules)| modules.iter().copied())
        .collect();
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
        "udf",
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

    // And each category says why it is there, in the file a person will read.
    let blocklist = text(&build("", &Nothing), BLOCKLIST);
    assert!(blocklist.contains("# FireWire"), "{blocklist}");
    assert!(blocklist.contains("squashfs is not here"), "{blocklist}");
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let Err(error) = atomos_modules::hardening::Hardening.run(
        &Step::new(
            "hardening",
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
        error.to_string().contains("forwarding"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_tree_that_refuses_the_write_says_which_file() {
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let mut blocked = Rootfs::new();
    blocked.link("/etc", "usr/etc").expect("a link");

    let Err(error) = atomos_modules::hardening::Hardening.run(
        &Step::new(
            "hardening",
            "harden the kernel",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("forwards", "false"),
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
        atomos_journal::said(&error)
    );
}

#[test]
fn a_generator_whose_mask_cannot_be_linked_is_refused_saying_which_and_why() {
    use atomos_modulekit::module::Module as _;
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
            "hardening",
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
        panic!("a link cannot replace a directory");
    };
    let said = atomos_journal::said(&error);
    assert!(
        said.contains(
            "masking /etc/systemd/system-generators/systemd-ssh-generator, which binds sshd to \
             vsock and local sockets the ssh block does not declare"
        ),
        "{said}"
    );
}

// --- the oracle --------------------------------------------------------

/// The blocklist, asked of `modprobe` and of the Debian kernel it is for.
///
/// Three questions a test of our own cannot answer. Whether `modprobe` reads
/// the file the way it is meant — `--showconfig` says what it parsed. Whether
/// a blocked module really runs `/bin/false` when asked for — `--dry-run` says
/// what it would do. And whether a module that *depends* on a blocked one was
/// missed — the kernel's own `modules.dep` says what depends on what, so a
/// driver Debian adds next year that needs `firewire-core` is found here rather
/// than left half-loadable.
///
/// Against the build machine's own kernel, which is only meaningful on a machine
/// that is Debian stable itself (§12c), like the package-name oracle.
#[test]
#[ignore = "an oracle: needs modprobe and a Debian kernel, and the mechanism stage runs it"]
fn modprobe_reads_the_blocklist_the_way_it_is_meant() {
    use std::process::Command;

    let blocklist = text(&build("", &Nothing), BLOCKLIST);
    let temporary = tempfile::Builder::new()
        .prefix("atomos-blocklist-")
        .suffix(".conf")
        .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a file of the test's own");
    let file = temporary.path();
    std::fs::write(file, &blocklist).expect("a file for modprobe to read");
    let config = format!("--config={}", file.display());

    let modprobe = |arguments: &[&str]| {
        let out = Command::new("/usr/sbin/modprobe")
            .arg(&config)
            .args(arguments)
            .output()
            .expect("modprobe runs");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };

    // What it parsed. modprobe spells every name with underscores.
    let parsed = modprobe(&["--showconfig"]);
    let blocked: Vec<String> = atomos_modules::blocklist::BLOCKED
        .iter()
        .flat_map(|(_, modules)| modules.iter().map(|m| m.replace('-', "_")))
        .collect();
    for module in &blocked {
        assert!(
            parsed.contains(&format!("install {module} /bin/false")),
            "modprobe did not read the line for {module}"
        );
    }

    // What the running kernel has, and what depends on what.
    let release = String::from_utf8(
        Command::new("uname")
            .arg("-r")
            .output()
            .expect("uname runs")
            .stdout,
    )
    .expect("text");
    let dep = std::fs::read_to_string(format!("/lib/modules/{}/modules.dep", release.trim()))
        .expect("the kernel's own dependency list");
    let name = |path: &str| {
        let file = path.rsplit('/').next().unwrap_or(path);
        file.split(".ko").next().unwrap_or(file).replace('-', "_")
    };
    let graph: Vec<(String, Vec<String>)> = dep
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(module, needs)| (name(module), needs.split_whitespace().map(name).collect()))
        .collect();

    // Every blocked module the kernel has is refused when asked for by name:
    // what modprobe would run to load it, which it says whether or not this
    // machine has it loaded already -- `--dry-run` says nothing of one
    // that is, as the build machine's own `udf` was once a disc was read.
    for module in &blocked {
        if !graph.iter().any(|(have, _)| have == module) {
            // Not built in this kernel -- cramfs, today. Harmless to list, and
            // listed so that it stays out if Debian ever builds it.
            continue;
        }
        let would = modprobe(&["--show-depends", module]);
        assert!(
            would.contains("install /bin/false"),
            "{module} would load:\n{would}"
        );
    }

    // Nothing that needs a blocked module was left out of the list.
    let missed: Vec<&String> = graph
        .iter()
        .filter(|(module, needs)| {
            !blocked.contains(module) && needs.iter().any(|need| blocked.contains(need))
        })
        .map(|(module, _)| module)
        .collect();
    assert!(
        missed.is_empty(),
        "these need a blocked module and are not blocked themselves: {missed:?}"
    );

    // And the image stays mountable.
    let squashfs = modprobe(&["--dry-run", "--verbose", "squashfs"]);
    assert!(!squashfs.contains("/bin/false"), "{squashfs}");
}
