// SPDX-License-Identifier: Apache-2.0

//! The promises every image keeps.
//!
//! Each of these is also a derived expectation, which is the point: the claim
//! and the thing that makes it true are two halves of one statement, and a
//! test that only asked one of them would let them drift apart.

mod common;
#[path = "hardening/udisks_levels.rs"]
mod udisks_levels;

use std::collections::{BTreeMap, BTreeSet};

use atomos_config::expectations;
use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::build::Build;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_modules::systemd::exposure::{
    Exposure, Reading, badnesses, exposure, exposure_read, said,
};

use common::build;
use common::files::{InImage, contents, text};
use common::sandboxes::{Nothing, Recording};
use udisks_levels::{Level, UDISKS_BUILT_IN, WITH_UDISKS, allowed, computed, level};

/// A function that makes one of the machines a test builds.
type Machine = fn() -> atomos_config::schema::Config;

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

/// A machine with a desktop session for Ada, a person.
fn a_person_s_desktop() -> atomos_config::schema::Config {
    common::alone(A_PERSON_S_DESKTOP)
}

/// Ada's account and her desktop session.
const A_PERSON_S_DESKTOP: &str =
    "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n";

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
    // The early units of the packages' stopped with the machine (roadmap
    // M0.605), each claimed as its module lays it: every file claim held
    // by what the modules write is claims.rs's.
    assert_eq!(
        asked("hardening:stopped_with_the_machine/"),
        expectations::STOPPED_WITH_THE_MACHINE
            .iter()
            .map(|(unit, _)| (*unit).to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        asked("system:keyboard/stopped_with_the_machine/"),
        expectations::CONSOLE_STOPPED_WITH_THE_MACHINE.map(str::to_owned)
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
            // kernel's command line says, that every unit is held under its
            // exposure ceiling or a debt row, what AppArmor confines, that
            // no enforcer refused anything, that the resolver runs under
            // atomos's own unit, and that no unit of root's with a local
            // socket reaches the manager (from inside its own confinement,
            // which the unit module's own tests hold it to). Nothing in a
            // sysctl file could say any of them; the machine is asked, the
            // module claims have a test of their own below, the command
            // line's the delivery step's, the services' script one beside the
            // derivation, and the resolver's unit its render test and its
            // decision table.
            if held_by_the_audit(rest, &image) {
                continue;
            }
            if matches!(claim.check, Check::NoPrivateKeyMaterial { .. })
                || rest == "exposure/every_unit_held"
                || rest.starts_with("apparmor/")
                || rest == "nothing_refused"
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
                // The early sockets of systemd's stopped with the machine:
                // the file each claims, held to what the module writes by
                // claims.rs, its claims to the table by a test below.
                || rest.starts_with("stopped_with_the_machine/")
                // That no socket of sshd's is there but the ssh block's: what
                // the generator's mask is for, asked of a running machine
                // handed an ssh.listen credential, which only one shows.
                || rest == "ssh_declared_only"
            {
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
        Check, KERNEL_SETTINGS_FILE, KernelSetting, PtraceScope, kernel_settings,
    };

    let machines: [(Machine, bool, PtraceScope); 3] = [
        (consumer, false, PtraceScope::Administrators),
        (provider, true, PtraceScope::Administrators),
        (a_person_s_desktop, false, PtraceScope::Descendants),
    ];
    for (made, forwards, ptrace) in machines {
        let config = made();
        let image = common::build_config(&config, &Nothing);
        let written = text(&image, KERNEL_SETTINGS_FILE);
        let settings: Vec<&str> = written
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        let mut table: Vec<String> = kernel_settings(forwards, ptrace)
            .map(KernelSetting::parameter)
            .map(|(key, value)| format!("{key} = {value}"))
            .collect();
        table.sort();
        assert_eq!(
            settings, table,
            "the table's rows, in the order of their keys"
        );

        let claims = expectations::derive(&config);
        let asks = |id: &str, setting: &str| {
            claims.iter().any(|claim| {
                claim.id == id
                    && matches!(
                        &claim.check,
                        Check::KernelSetting { name, held: true, .. } if name == setting
                    )
            })
        };
        for setting in kernel_settings(forwards, ptrace) {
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
fn every_setting_is_read_back_by_the_test_daemon_and_the_module_installs_no_program_for_it() {
    // Requirement: the claims read every kernel setting back under
    // /proc/sys themselves (the claim kind `kernel-setting`), never with
    // `sysctl`, so that procps leaves every image nothing else needs it on
    // (M4.133): the module hands dpkg nothing for its settings -- AppArmor's
    // parser alone, where the machine loads a profile (`parser_on`).
    // Technique: a machine of each role, built with a sandbox that records
    // what dpkg is handed. Oracle: the claims derived for it, and the
    // packages handed.
    for config in [consumer(), provider()] {
        let by_a_program: Vec<String> = expectations::derive(&config)
            .into_iter()
            .filter(|claim| {
                use expectations::Check;
                let (Check::CommandOutputContains { argv, .. }
                | Check::CommandOutputExcludes { argv, .. }
                | Check::CommandSucceeds { argv }) = &claim.check
                else {
                    return false;
                };
                argv.first().is_some_and(|program| program == "sysctl")
            })
            .map(|claim| claim.id)
            .collect();
        assert!(by_a_program.is_empty(), "{by_a_program:?}");
        let sandbox = Recording::default();
        common::build_config(&config, &sandbox);
        let installed = sandbox.installed();
        assert!(
            !installed.iter().any(|name| name == "procps"),
            "{installed:?}"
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

/// Verifies: REQ-SEC-131, REQ-SEC-132. Technique: partition. Oracle:
/// specification (Q-577).
#[test]
fn a_desktop_session_s_machine_traces_what_it_starts_and_every_other_nothing() {
    // Q-577: the scope the file holds is the one the configuration's
    // contents decide, written once, beside nothing that says it again --
    // 1 with a desktop session, 2 on a machine without one, a router's and
    // a kiosk's among them.
    let machines: [(Machine, &str); 4] = [
        (a_person_s_desktop, "1"),
        (consumer, "2"),
        (provider, "2"),
        (|| common::alone(A_KIOSK), "2"),
    ];
    for (made, value) in machines {
        let config = made();
        let image = common::build_config(&config, &Nothing);
        let written = text(&image, expectations::KERNEL_SETTINGS_FILE);
        let said: Vec<&str> = written
            .lines()
            .filter(|line| line.starts_with("kernel.yama."))
            .collect();
        assert_eq!(
            said,
            [format!("kernel.yama.ptrace_scope = {value}")],
            "{written}"
        );
    }
}

/// A kiosk's one page, shown as the service account `kiosk`.
const A_KIOSK: &str = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
                       url: \"https://example.com/lobby\"\n";

#[test]
fn the_step_says_which_of_the_two_it_is() {
    let config = provider();
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    // The module's other step is the one loader of the enforced profiles,
    // which every machine has for the USB admission's two units.
    let steps: Vec<_> = plan::steps_of(&plan, atomos_modules::hardening::ID)
        .into_iter()
        .filter(|planned| !planned.step.inputs.contains_key("enforced"))
        .collect();
    assert_eq!(steps.len(), 1);
    assert_eq!(
        steps[0].step.summary,
        "Harden kernel settings, and enable IP forwarding"
    );
}

/// Verifies: STD-SEC-77, M4.9 (the coordinator's ruling of 2026-12-30 on
/// simpler-r31 E2). Technique: partition -- a machine with a pool, whose
/// ARC's unit is enforced, and one without, which enforces the USB
/// admission's two units alone, as every machine does (D-20261230-0038-3)
/// -- and every machine of every example project. Oracle: the claims' own
/// list (`expectations::enforced_on`).
///
/// Where a unit is enforced, the module plans a step of its own that lays
/// the one loader of the enforced profiles, naming exactly the profiles
/// the claims ask enforced there; where none is, no such step.
#[test]
fn the_one_loader_is_a_step_of_its_own_where_a_profile_is_enforced() {
    for example in common::every_example_machine() {
        let (config, _) = common::assembled_as_built(&example);
        let plan = common::plan_of(&example);
        let named: Vec<&str> = plan::steps_of(&plan, atomos_modules::hardening::ID)
            .iter()
            .filter_map(|planned| planned.step.inputs.get("enforced"))
            .map(String::as_str)
            .collect();
        let profiles: Vec<String> = expectations::enforced_on(&config)
            .iter()
            .map(|unit| unit.trim_end_matches(".service").to_owned())
            .collect();
        let wanted = profiles.join(" ");
        assert_eq!(
            named,
            if profiles.is_empty() {
                Vec::new()
            } else {
                vec![wanted.as_str()]
            },
            "{example}"
        );
    }
    let pooled = common::alone(
        "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
         path: /srv\n",
    );
    let registry = atomos_modules::registry().expect("it registers");
    for (config, enforced) in [
        (
            &pooled,
            &["atomos-hotplug", "atomos-hotplug-open", "atomos-zfs-arc"][..],
        ),
        (&consumer(), &["atomos-hotplug", "atomos-hotplug-open"][..]),
    ] {
        let plan = plan::derive(config, &registry, &Auxiliary::new()).expect("a plan");
        let steps = plan::steps_of(&plan, atomos_modules::hardening::ID);
        let loading: Vec<_> = steps
            .iter()
            .filter(|planned| planned.step.inputs.contains_key("enforced"))
            .collect();
        assert_eq!(loading.len(), 1, "{} steps", steps.len());
        for planned in loading {
            assert_eq!(
                planned.step.summary,
                "Load the enforced AppArmor profiles at each start"
            );
            let profiles: Vec<String> = expectations::enforced_on(config)
                .iter()
                .map(|unit| unit.trim_end_matches(".service").to_owned())
                .collect();
            assert_eq!(
                planned.step.inputs.get("enforced"),
                Some(&profiles.join(" "))
            );
            assert_eq!(profiles, enforced);
        }
    }
}

/// The units of `list` the image `image` lays, by their unit files under
/// systemd's directories of units.
fn laid_of<'list>(image: &Rootfs, list: &[&'list str]) -> BTreeSet<&'list str> {
    let laid: BTreeSet<&str> = image
        .entries()
        .keys()
        // The image's keys are its paths without their leading `/`.
        .map(|path| path.trim_start_matches('/'))
        .filter(|path| {
            path.starts_with("etc/systemd/system/") || path.starts_with("usr/lib/systemd/system/")
        })
        .filter_map(|path| path.rsplit('/').next())
        .collect();
    list.iter()
        .copied()
        .filter(|unit| laid.contains(unit))
        .collect()
}

/// Whether every unit of `list` the machine `from` lays (`laid`) is among
/// the units its configuration enforces (`reached`, `enforced_on`'s answer):
/// the error names each missed unit and the machine.
fn reached_where_laid(from: &str, laid: &BTreeSet<&str>, reached: &[String]) -> Result<(), String> {
    let missed: Vec<&str> = laid
        .iter()
        .copied()
        .filter(|unit| !reached.iter().any(|enforced| enforced == unit))
        .collect();
    if missed.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{from} lays {} of ENFORCED, which enforced_on does not reach: its profile is \
             loaded by no loader",
            missed.join(", ")
        ))
    }
}

/// Every configuration there is ([`common::projects::every_configuration`]),
/// each machine built in process with what it copies read from beside its
/// file, and the keys a build reads from beside its project.
fn built_everywhere() -> Vec<(String, common::Built)> {
    common::projects::every_configuration()
        .into_iter()
        .map(|(from, config)| {
            let beside = std::path::Path::new(&from)
                .parent()
                .filter(|directory| directory.is_dir())
                .map_or_else(common::nothing_to_read, Sources::new);
            let built = common::built_config(common::as_built(config), &beside);
            (from, built)
        })
        .collect()
}

/// Verifies: M4.9, D-20261230-1133 as amended (archreview-r152 R152-1
/// (b)). Technique: property over every configuration the repository holds
/// -- the pairwise variants, the examples and the CLI's fixtures, each
/// built. Oracle: the image's own laid units against
/// [`expectations::ENFORCED`], never `enforced_on`'s own parts.
///
/// Every unit of `ENFORCED` an image lays is one its configuration
/// enforces (`enforced_on`), and the one loader of that image names its
/// profile; a name of the list that no configuration lays is said.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn every_enforced_unit_an_image_lays_is_reached_and_its_profile_loaded() {
    let mut laid_anywhere: BTreeSet<&str> = BTreeSet::new();
    let built = built_everywhere();
    assert!(built.len() > 1, "more than one configuration built");
    for (from, built) in &built {
        let laid = laid_of(&built.image, expectations::ENFORCED);
        let reached = expectations::enforced_on(&built.config);
        assert_eq!(reached_where_laid(from, &laid, &reached), Ok(()));
        if !laid.is_empty() {
            let loader = text(
                &built.image,
                &format!(
                    "/etc/systemd/system/{}",
                    expectations::profiles_loader_unit()
                ),
            );
            for unit in &laid {
                let profile = format!("/etc/apparmor.d/{}", unit.trim_end_matches(".service"));
                assert!(
                    loader.lines().any(|line| line.starts_with("ExecStart=")
                        && line.split_whitespace().any(|word| word == profile)),
                    "{from}: the one loader does not load {profile}:\n{loader}"
                );
            }
        }
        laid_anywhere.extend(laid);
    }
    let unlaid: Vec<&str> = expectations::ENFORCED
        .iter()
        .copied()
        .filter(|unit| !laid_anywhere.contains(unit))
        .collect();
    eprintln!("the names of ENFORCED no configuration here lays: {unlaid:?}");
    assert!(
        laid_anywhere.contains(atomos_config::schema::storage::ARC_UNIT),
        "{laid_anywhere:?}"
    );
}

/// Verifies: the breaker of
/// [`every_enforced_unit_an_image_lays_is_reached_and_its_profile_loaded`].
/// Technique: mutation of the list, in the test alone. Oracle: the test's
/// own message.
///
/// A unit planted in a copy of `ENFORCED` -- one the pooled machine lays,
/// reached by none of `enforced_on`'s parts -- is missed, by its name and
/// the machine's.
#[test]
fn a_planted_unit_laid_and_reached_by_nothing_is_missed_by_name() {
    let built = common::built(
        "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
         path: /srv\n",
    );
    // A unit the pooled machine lays, which no part of `enforced_on`
    // reaches: its pool's import.
    let planted = "atomos-pool-import-data.service";
    let image = built.image;
    let mut list = expectations::ENFORCED.to_vec();
    list.push(planted);
    let laid = laid_of(&image, &list);
    assert!(laid.contains(planted), "{laid:?}");
    let reached = expectations::enforced_on(&built.config);
    assert_eq!(
        reached_where_laid("the pooled machine", &laid, &reached),
        Err(format!(
            "the pooled machine lays {planted} of ENFORCED, which enforced_on does not reach: \
             its profile is loaded by no loader"
        ))
    );
    // Without the planted unit, the same machine holds.
    let shipped = laid_of(&image, expectations::ENFORCED);
    assert_eq!(
        reached_where_laid("the pooled machine", &shipped, &reached),
        Ok(())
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
    let every: Vec<&str> = atomos_config::expectations::blocklist::BLOCKED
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

    // And one that says whether the machine forwards, and not its ptrace
    // scope -- or a value of it atomos never sets: 0, which lets every
    // process of an account trace every other, and 3, which no reboot
    // undoes (Q-577).
    for scope in [None, Some("0"), Some("3")] {
        let step = Step::new(
            atomos_modules::hardening::ID,
            "harden the kernel",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("forwards", "false")
        .with("udisks", "false");
        let step = match scope {
            Some(value) => step.with("ptrace_scope", value),
            None => step,
        };
        let Err(error) = atomos_modules::hardening::Hardening.run(
            &step,
            &mut Build {
                image: &mut image,
                sources: &common::nothing_to_read(),
                sandbox: &common::sandboxes::Nothing,
                written: &atomos_modulekit::written::Written::default(),
            },
        ) else {
            panic!("a step whose ptrace scope is {scope:?} should be refused");
        };
        let said = scope.map_or_else(|| "not there".to_owned(), |value| format!("{value:?}"));
        assert!(
            error.to_string().contains(&format!(
                "a step whose ptrace scope is {said}, no scope atomos sets"
            )),
            "{}",
            atomos_error::said(&error)
        );
        assert!(!image.exists(atomos_config::expectations::KERNEL_SETTINGS_FILE));
    }

    // And one that says whether the machine forwards and its ptrace scope,
    // and not whether udisks is there to read its mount options.
    let Err(error) = atomos_modules::hardening::Hardening.run(
        &Step::new(
            atomos_modules::hardening::ID,
            "harden the kernel",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("forwards", "false")
        .with("ptrace_scope", "2"),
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
        .with("ptrace_scope", "2")
        .with("udisks", "false")
        .with("seated", "false"),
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

/// Verifies: REQ-RESOURCE-51. Technique: partition -- a key sysctl.d(5)
/// reads as another, in a step's cluster input. Oracle: sysctl.d(5) (a
/// leading `-` ignores a failure to set the key): refused in the
/// hardening module's name, naming the key, and the file not written.
#[test]
fn a_cluster_setting_sysctl_d_cannot_hold_is_refused_and_nothing_written() {
    // The planner gives a member the kubelet's keys; a key spelt with
    // sysctl.d(5)'s leading `-` would have systemd-sysctl pass over a key it
    // fails to set -- a member left as it was, silently. Refused, naming the
    // key, and the file not written with the rest.
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = Rootfs::new();
    let Err(error) = atomos_modules::hardening::Hardening.run(
        &Step::new(
            atomos_modules::hardening::ID,
            "harden the kernel",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("forwards", "false")
        .with("ptrace_scope", "2")
        .with("udisks", "false")
        .with("seated", "false")
        .with("cluster:-vm.overcommit_memory", "1"),
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a key sysctl.d reads as another is no setting");
    };
    let why = atomos_error::said(&error);
    assert!(
        why.contains("a kernel parameter's key") && why.contains("-vm.overcommit_memory"),
        "{why}"
    );
    assert!(!image.exists("/etc/sysctl.d/90-atomos.conf"), "{why}");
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
        .with("ptrace_scope", "2")
        .with("udisks", "false")
        .with("seated", "false"),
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
/// Against the build machine's own kernel, which is only meaningful on a machine
/// that is Debian stable itself (§12c), like the package-name oracle.
#[test]
#[ignore = "an oracle: needs a Debian kernel's module tree, and the mechanism stage runs it"]
fn debian_s_kernel_has_no_blocked_module_built_in_and_none_needs_one_unlisted() {
    let blocked: Vec<String> = atomos_config::expectations::blocklist::names()
        // As Kbuild spells a name, folded here as the oracle reads the
        // kernel's own files below: independent of the reader under test.
        .map(|name| name.replace('-', "_"))
        .collect();

    let release = String::from_utf8(
        atomos_testkit::run::command("uname")
            .arg("-r")
            .output()
            .expect("uname runs")
            .stdout,
    )
    .expect("text");
    let tree = format!("/lib/modules/{}", release.trim());
    let read = |file: &str| {
        std::fs::read_to_string(format!("{tree}/{file}")).unwrap_or_else(|error| {
            panic!("the kernel's own {file}: {}", atomos_error::said(&error))
        })
    };
    let name = |path: &str| {
        let file = path.rsplit('/').next().unwrap_or(path);
        file.split(".ko").next().unwrap_or(file).replace('-', "_")
    };

    // Nothing the list names is part of the kernel: each one is a module
    // of its own or not built at all (cramfs, today), and either way the
    // kernel refuses it by name.
    let in_the_kernel: Vec<String> = read("modules.builtin").lines().map(name).collect();
    assert!(
        !in_the_kernel.is_empty(),
        "the kernel lists nothing built in"
    );
    let built_in: Vec<&String> = blocked
        .iter()
        .filter(|module| in_the_kernel.contains(module))
        .collect();
    assert!(
        built_in.is_empty(),
        "built into the kernel, where nothing refuses them: {built_in:?}"
    );

    // Nothing that needs a blocked module was left out of the list.
    let graph: Vec<(String, Vec<String>)> = read("modules.dep")
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(module, needs)| (name(module), needs.split_whitespace().map(name).collect()))
        .collect();
    assert!(!graph.is_empty(), "the kernel lists no module");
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
    "bluetooth",
    "sgx",
    "tss",
];

/// Where atomos's own units are written, and the drop-ins it lays over a
/// package's, as the image's tree keys them.
const WRITTEN: &str = "etc/systemd/system";

/// Where a package's units lie, as the image's tree keys them.
const PACKAGED: &str = "usr/lib/systemd/system";

/// Every service of `image` whose ceiling atomos wrote -- a unit of its own,
/// or a package's under its hardening drop-in -- with the texts systemd
/// reads for it, the unit's own first and the one its ceiling is in last.
fn ceilinged(image: &Rootfs) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for (path, entry) in image.entries() {
        let Some(rest) = path.strip_prefix(&format!("{WRITTEN}/")) else {
            continue;
        };
        // What the builder writes is a file; a link enables one.
        let atomos_modulekit::rootfs::Content::File(bytes) = &entry.content else {
            continue;
        };
        let own = String::from_utf8(bytes.clone()).expect("a unit is UTF-8");
        if let Some(unit) = rest.strip_suffix(&format!(".d/{}", expectations::HARDENING_DROP_IN)) {
            let packaged = contents(image, &InImage::within(PACKAGED, unit)).unwrap_or_default();
            out.insert(unit.to_owned(), vec![packaged, own]);
        } else if !rest.contains('/') && rest.ends_with(".service") {
            out.insert(rest.to_owned(), vec![own]);
        }
    }
    out
}

/// Every service of a package's that `image` lays its hardening drop-in
/// over -- a system unit or a person's -- by its name: the units whose
/// package's own text decides, with the drop-in, what systemd scores. A
/// socket's drop-in is none of them: systemd's assessment of a unit's
/// exposure is of services alone (systemd-analyze(1), `security`).
fn hardened_packaged(image: &Rootfs) -> BTreeSet<String> {
    image
        .entries()
        .keys()
        .filter_map(|path| {
            let (directory, file) = path.rsplit_once('/')?;
            let unit = directory.rsplit('/').next()?.strip_suffix(".d")?;
            (file == expectations::HARDENING_DROP_IN && unit.ends_with(".service"))
                .then(|| unit.to_owned())
        })
        .collect()
}

/// Where Debian's own texts of the packages' units lie, each as its package
/// ships it, which `hardened.rs`'s oracle scores under atomos's drop-in.
fn debian_s_units() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/units")
}

/// Those of `units` whose package's own text is not in `fixtures`.
fn without_debian_s_text(units: &BTreeSet<String>, fixtures: &std::path::Path) -> Vec<String> {
    units
        .iter()
        .filter(|unit| !fixtures.join(unit).is_file())
        .cloned()
        .collect()
}

/// Requirement: every service of a package's that an image of the
/// examples lays its hardening drop-in over has its package's own text among the
/// fixtures, so that `hardened.rs`'s oracle can score it as the machine
/// reads it: the images here are built on a stand-in whose packages' units
/// say nothing of their walls (the coordinator's word on M4.116,
/// 2026-12-30). Technique: every example's every machine, the set taken
/// from their images, never kept by hand. Oracle: the fixtures' directory.
#[test]
fn every_package_service_an_example_hardens_has_debian_s_text_among_the_fixtures() {
    let mut hardened = BTreeSet::new();
    for machine in &common::every_example_machine() {
        let (_, image) = common::example_in(machine, with_the_packages_groups());
        hardened.extend(hardened_packaged(&image));
    }
    // Not vacuous: the examples harden packages' daemons.
    assert!(!hardened.is_empty());
    assert_eq!(
        without_debian_s_text(&hardened, &debian_s_units()),
        Vec::<String>::new(),
        "of {hardened:?}"
    );
}

/// The breaker of the test above: a fixture taken away is named by its
/// unit, and the units whose text is there are not.
#[test]
fn a_package_service_whose_text_is_not_among_the_fixtures_is_named() {
    let units: BTreeSet<String> = ["NetworkManager.service", "zfs-zed.service"]
        .map(str::to_owned)
        .into();
    assert_eq!(
        without_debian_s_text(&units, &debian_s_units()),
        Vec::<String>::new()
    );
    let temporary = common::directory("fixtures");
    std::fs::copy(
        debian_s_units().join("NetworkManager.service"),
        temporary.path().join("NetworkManager.service"),
    )
    .expect("copied");
    assert_eq!(
        without_debian_s_text(&units, temporary.path()),
        ["zfs-zed.service"]
    );
}

/// The programs of Debian 13's procps, which leaves the images (M4.133).
const PROCPS_PROGRAMS: [&str; 19] = [
    "free", "kill", "pgrep", "pidof", "pidwait", "pkill", "pmap", "ps", "pwdx", "skill", "slabtop",
    "snice", "sysctl", "tload", "top", "uptime", "vmstat", "w", "watch",
];

/// The assignments of the section `of` of the unit file `own`, key and value.
fn assignments(own: &str, of: &str) -> Vec<(String, String)> {
    let read = atomos_unit_file::UnitFile::read(own).expect("a unit's text reads");
    read.sections()
        .iter()
        .filter(|section| section.name == of)
        .flat_map(|section| section.assignments.iter())
        .map(|assignment| (assignment.key.clone(), assignment.value.clone()))
        .collect()
}

/// Every package's service `image` runs: its preset enables it and no unit of
/// the machine's own takes its place, or one of those requires or binds it.
fn packaged_services_run(image: &Rootfs) -> BTreeSet<String> {
    let preset = text(image, atomos_modules::systemd::presets::PRESET);
    let mut run: BTreeSet<String> = preset
        .lines()
        .filter_map(|line| line.strip_prefix("enable "))
        .filter(|unit| unit.ends_with(".service") && !unit.contains(' '))
        .filter(|unit| {
            image
                .entry(&format!("/etc/systemd/system/{unit}"))
                .is_none()
        })
        .map(str::to_owned)
        .collect();
    let mut asked: Vec<String> = run.iter().cloned().collect();
    while let Some(unit) = asked.pop() {
        let own = std::fs::read_to_string(debian_s_units().join(&unit)).unwrap_or_default();
        for (key, value) in assignments(&own, "Unit") {
            for pulled in value
                .split_whitespace()
                .filter(|_| key == "Requires" || key == "BindsTo")
            {
                if pulled.ends_with(".service") && run.insert(pulled.to_owned()) {
                    asked.push(pulled.to_owned());
                }
            }
        }
    }
    run
}

/// The keys of `unit`'s `[Service]` section a drop-in over it in `image`
/// assigns empty: the package's commands of them systemd never runs.
fn emptied(image: &Rootfs, unit: &str) -> BTreeSet<String> {
    let within = format!("etc/systemd/system/{unit}.d/");
    let mut keys = BTreeSet::new();
    for (path, entry) in image.entries() {
        if let (Some(own), atomos_modulekit::rootfs::Content::File(bytes)) =
            (path.strip_prefix(&within), &entry.content)
            && std::path::Path::new(own)
                .extension()
                .is_some_and(|extension| extension == "conf")
        {
            let lines = assignments(&String::from_utf8_lossy(bytes), "Service");
            keys.extend(
                lines
                    .into_iter()
                    .filter(|(_, value)| value.trim().is_empty())
                    .map(|(key, _)| key),
            );
        }
    }
    keys
}

/// The commands of Debian's text `own` of a unit that name a program of
/// procps's, but those of the keys `emptied`, each as its line.
fn procps_commands(own: &str, emptied: &BTreeSet<String>) -> Vec<String> {
    assignments(own, "Service")
        .into_iter()
        .filter(|(key, value)| {
            key.starts_with("Exec")
                && !emptied.contains(key)
                && value
                    .trim_start_matches(['@', '-', ':', '+', '!', '|'])
                    .split_whitespace()
                    .next()
                    .and_then(|program| program.rsplit('/').next())
                    .is_some_and(|program| PROCPS_PROGRAMS.contains(&program))
        })
        .map(|(key, value)| format!("{key}={value}"))
        .collect()
}

/// Requirement: no package's service an image enables, or one it requires,
/// runs a program of procps's, which leaves the images (M4.133), but where
/// its package depends on procps. Technique: every example's every machine,
/// against Debian's own texts of the units (trixie's, read 2026-12-31) and
/// the image's drop-ins. Oracle: Debian 13's procps's list of programs.
#[test]
fn no_package_service_an_image_runs_calls_a_program_of_procps_s() {
    let mut without_text = BTreeSet::new();
    let mut calling = Vec::new();
    let mut run = BTreeSet::new();
    for machine in &common::every_example_machine() {
        let (_, image) = common::example_in(machine, with_the_packages_groups());
        for unit in packaged_services_run(&image) {
            let Ok(own) = std::fs::read_to_string(debian_s_units().join(&unit)) else {
                without_text.insert(unit);
                continue;
            };
            // openssh-server depends on procps, and brings it wherever it is.
            if unit != "ssh.service" {
                for line in procps_commands(&own, &emptied(&image, &unit)) {
                    calling.push(format!("{machine}: {unit}: {line}"));
                }
            }
            run.insert(unit);
        }
    }
    // Not vacuous: the examples run the reloads the drop-ins clear.
    for cleared in ["smartmontools.service", "wpa_supplicant.service"] {
        assert!(run.contains(cleared), "{run:?}");
    }
    assert_eq!(without_text, BTreeSet::new(), "of {run:?}");
    assert_eq!(calling, Vec::<String>::new());
}

/// The breaker of the test above: Debian's `wpa_supplicant` unit reloads by
/// `/bin/kill`, which a drop-in that empties the reload takes away.
#[test]
fn a_reload_by_kill_is_named_until_a_drop_in_empties_it() {
    let own = std::fs::read_to_string(debian_s_units().join("wpa_supplicant.service"))
        .expect("Debian's unit");
    let emptied = BTreeSet::from(["ExecReload".to_owned()]);
    let (named, gone) = (
        procps_commands(&own, &BTreeSet::new()),
        procps_commands(&own, &emptied),
    );
    assert_eq!(named, ["ExecReload=/bin/kill -HUP $MAINPID"]);
    assert!(gone.is_empty(), "{gone:?}");
}

/// The checks of systemd's the texts systemd reads for a unit leave more
/// open than a unit granted nothing does -- the one the unit builder writes
/// for a program that asks for nothing, the baseline and a user of the
/// moment --, by their fields: what the unit's grants, its account and the
/// lifts of its package's daemon open.
fn opened_beyond_the_baseline(texts: &[&str]) -> Vec<&'static str> {
    let nothing = common::units::unit_of(&common::units::plain_service());
    let at_most: BTreeMap<&str, u64> = badnesses(&[&nothing], Reading::Running)
        .into_iter()
        .map(|(field, badness)| (field, badness.unwrap_or(0)))
        .collect();
    badnesses(texts, Reading::Running)
        .into_iter()
        .filter(|(field, badness)| badness.unwrap_or(0) > at_most[field])
        .map(|(field, _)| field)
        .collect()
}

/// Verifies: REQ-SEC-152, STD-SEC-32, STD-SEC-34 (CONTRIBUTING §12b, §12e); the
/// architecture review's round 4, F-B4; the coordinator's ruling on M4.116
/// (2026-12-28, 2). Requirement: every unit atomos writes, and every
/// drop-in it lays over a package's daemon, says the ceiling its walls
/// derive, so that none is left without one -- the half of
/// `hardening:exposure/every_unit_held` the build already knows, before any
/// machine runs; a unit of `/etc/systemd/system` atomos does not write is
/// run as shipped for its reason, or excepted by a grant. And every ceiling
/// stands in one committed table, `tests/golden/hardening/ceilings.txt`,
/// beside the checks of systemd's its grants leave open beyond the
/// baseline's: a ceiling that rises is a change of the table, read in the
/// review with the check its grant opened, never one that comes along
/// unseen. Technique: every example's every machine (the whole population
/// the project ships as a reference). Oracle: the builder's derivation from
/// the texts systemd reads (`systemd::exposure`), which the oracle below
/// holds to systemd's own score; `expectations::holding` for the units it
/// does not write; the committed table, as the reviewed golden copy.
#[test]
fn every_unit_an_example_s_modules_write_says_the_ceiling_its_walls_derive() {
    let machines = common::every_example_machine();
    assert!(machines.len() >= 9, "{machines:?}");
    let (mut ceilinged_units, mut unsaid) = (0, Vec::new());
    let mut table = BTreeSet::new();
    for machine in &machines {
        let (config, image) = common::example_in(machine, with_the_packages_groups());
        let held = ceilinged(&image);
        for (unit, texts) in &held {
            let own = texts.last().expect("the file with the ceiling");
            let Some(ceiling) = said(own) else {
                unsaid.push(format!("{machine}: {unit}"));
                continue;
            };
            let mut without = own
                .lines()
                .filter(|line| !line.starts_with(&format!("{}=", expectations::CEILING)))
                .collect::<Vec<_>>()
                .join("\n");
            without.push('\n');
            let mut read: Vec<&str> = texts.iter().map(String::as_str).collect();
            if let Some(last) = read.last_mut() {
                *last = &without;
            }
            assert_eq!(ceiling, exposure(&read), "{machine}: {unit}");
            table.insert(opened_beyond_the_baseline(&read).into_iter().fold(
                format!("{unit} {ceiling}\n"),
                |mut row, field| {
                    row.push_str("    ");
                    row.push_str(field);
                    row.push('\n');
                    row
                },
            ));
            ceilinged_units += 1;
        }
        for (path, entry) in image.entries() {
            let Some(unit) = path.strip_prefix(&format!("{WRITTEN}/")) else {
                continue;
            };
            if unit.contains('/')
                || !unit.ends_with(".service")
                || held.contains_key(unit)
                || !matches!(entry.content, atomos_modulekit::rootfs::Content::File(_))
            {
                continue;
            }
            if !matches!(
                expectations::holding(&config, unit),
                expectations::UnitHolding::Excepted(_) | expectations::UnitHolding::AsShipped(_)
            ) {
                unsaid.push(format!("{machine}: {unit}"));
            }
        }
    }
    assert!(ceilinged_units > 0, "no unit of any example says a ceiling");
    assert!(
        unsaid.is_empty(),
        "held by no ceiling it says, run as shipped for no reason:\n{}",
        unsaid.join("\n")
    );
    common::golden_text(
        "hardening/ceilings",
        &table
            .into_iter()
            .fold(String::from(CEILINGS_HEADER), |out, row| out + &row),
    );
}

/// What the committed table of ceilings says it is.
const CEILINGS_HEADER: &str = "\
# Every ceiling a unit of an example says (X-AtomosExposure=, derived by the unit
# builder from its walls as systemd 257 scores them): a line for each unit and
# ceiling, and under it, a line each, the checks of systemd's (by their JSON
# fields) its grants leave open beyond a unit granted nothing -- the baseline,
# run as a user of the moment. A change that raises a ceiling changes its line
# here, and names under it the check its grant opened (the coordinator's ruling
# on M4.116, 2026-12-28).
";

/// A unit's score as systemd gives it, and each of its checks' badness by
/// its field, none where systemd passes it over.
type Scored = (Exposure, BTreeMap<String, Option<u64>>);

/// What `systemd-analyze security --offline` -- Debian's, pinned (decision
/// 0077) -- scores each of `units` at, with each check's badness, in a tree of its own holding what
/// `image` holds of units, atomos's and its packages' with every drop-in,
/// and each program a unit runs stood in for by an empty file.
fn scored(image: &Rootfs, units: &[String]) -> BTreeMap<String, Scored> {
    let temporary = common::oracle::scratch("atomos-exposure-");
    let root = temporary.path();
    common::oracle::laid_out(
        image,
        &[&format!("{WRITTEN}/"), &format!("{PACKAGED}/")],
        root,
    );
    for path in image.entries().keys() {
        if !(path.starts_with(&format!("{WRITTEN}/")) || path.starts_with(&format!("{PACKAGED}/")))
        {
            continue;
        }
        let Some(text) = contents(image, &InImage::keyed(path)) else {
            continue;
        };
        // Each program it runs, there to be found.
        for line in text.lines().filter(|line| line.starts_with("Exec")) {
            let Some(program) = line
                .split_once('=')
                .and_then(|(_, command)| command.split_whitespace().next())
                .map(|program| program.trim_start_matches(['-', '+', '!', '@', ':']))
                .filter(|program| program.starts_with('/'))
            else {
                continue;
            };
            let program = root.join(program.trim_start_matches('/'));
            if !program.exists() {
                std::fs::create_dir_all(program.parent().expect("a directory")).expect("a tree");
                std::fs::write(&program, b"").expect("the program");
            }
        }
    }
    let analyse = |json: bool| {
        let mut command = atomos_testkit::run::pinned("systemd-analyze");
        command
            .args(["security", "--offline=true", "--no-pager"])
            .arg(format!("--root={}", root.display()))
            .args(units)
            .env("LANG", "C");
        if json {
            // Every column, each check's badness among them.
            command
                .arg("--json=short")
                .env("SYSTEMD_ANALYZE_DEBUG", "1");
        }
        let out = command
            .output()
            .expect("systemd-analyze runs; the mechanism stage lays the environment out");
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (said, errors) = analyse(false);
    let mut scores = BTreeMap::new();
    for line in said.lines() {
        let Some(rest) = line.split("Overall exposure level for ").nth(1) else {
            continue;
        };
        let (unit, level) = rest.split_once(": ").expect("a unit and its level");
        let level = level.split_whitespace().next().expect("a level");
        let (whole, tenth) = level.split_once('.').expect("one decimal");
        scores.insert(
            unit.to_owned(),
            Exposure(
                whole.parse::<u32>().expect("a number") * 10
                    + tenth.parse::<u32>().expect("a number"),
            ),
        );
    }
    assert_eq!(
        scores.len(),
        units.len(),
        "systemd scored {} of {} units:\n{said}\n{errors}",
        scores.len(),
        units.len(),
    );
    // Each unit's checks, one table a line in the order asked.
    let (tables, _) = analyse(true);
    let tables: Vec<&str> = tables
        .lines()
        .filter(|line| line.starts_with('['))
        .collect();
    assert_eq!(tables.len(), units.len(), "a table of checks for each unit");
    units
        .iter()
        .zip(tables)
        .map(|(unit, table)| {
            let rows: Vec<atomos_json::Value> =
                atomos_json::from_str(table).expect("systemd's checks as JSON");
            let checks = rows
                .iter()
                .map(|row| {
                    let field = row["json_field"].as_str().expect("a field").to_owned();
                    // A check passed over is said as the largest number.
                    let badness = row["badness"]
                        .as_u64()
                        .filter(|badness| *badness != u64::MAX);
                    (field, badness)
                })
                .collect();
            (unit.clone(), (scores[unit], checks))
        })
        .collect()
}

/// The checks of a unit's whose badness the derivation reads otherwise than
/// systemd does, each `field=derived/systemd's`, `-` where one passes it
/// over.
fn differing(texts: &[&str], checks: &BTreeMap<String, Option<u64>>) -> String {
    use std::fmt::Write as _;
    let shown = |badness: Option<u64>| badness.map_or_else(|| "-".to_owned(), |b| b.to_string());
    badnesses(texts, Reading::Offline)
        .into_iter()
        .filter(|(field, derived)| checks.get(*field) != Some(derived))
        .fold(String::new(), |mut out, (field, derived)| {
            let systemd = checks
                .get(field)
                .map_or_else(|| "?".to_owned(), |b| shown(*b));
            let _ = write!(out, " {field}={}/{systemd}", shown(derived));
            out
        })
}

/// Verifies: REQ-SEC-152, STD-SEC-32. Requirement: the derivation the
/// ceiling a unit says is taken from scores the unit's walls as the systemd
/// every image ships does, so that the running machine holds each unit to
/// exactly what it was built with. Technique: equivalence partitioning over
/// every machine of every example project and every unit of each. Oracle:
/// `systemd-analyze security --offline`, systemd 257's own assessment, of
/// the unit and every drop-in beside it as the image carries them, held to
/// the derivation's offline reading ([`Reading`]), check by check: the
/// running machine's differs in `PrivateMounts` and in what of
/// `IPAddressAllow=` is the loopback's, which the derivation's own tests
/// hold to systemd's measured answers and its source, and the test above
/// holds the ceiling each unit says to the running reading. With breakers
/// ([`broken_of`]): the observer of the networks kept apart and a desktop
/// person's unit of their home's places, whose oracles of their own the
/// derivation took the place of, are among the units scored, and each, its
/// baseline's [`WALL`] taken away, is scored higher by systemd and as the
/// derivation reads it -- a wall gone is seen (the coordinator's ruling of
/// 2026-12-29 on M4.116).
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn systemd_scores_every_unit_of_every_example_as_the_derivation_does() {
    let mut differ = Vec::new();
    let (mut observers, mut places) = (0, 0);
    for machine in &common::every_example_machine() {
        let (config, image) = common::example_in(machine, with_the_packages_groups());
        let held = ceilinged(&image);
        // A template is scored by an instance of it.
        let asked: Vec<String> = held
            .keys()
            .map(|unit| unit.replace("@.service", "@scored.service"))
            .collect();
        let scores = scored(&image, &asked);
        for (unit, texts) in &held {
            let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
            let derived = exposure_read(&texts, Reading::Offline);
            let (systemd, checks) = &scores[&unit.replace("@.service", "@scored.service")];
            let checks_differing = differing(&texts, checks);
            if *systemd != derived || !checks_differing.is_empty() {
                differ.push(format!(
                    "{machine}: {unit} derives {derived}, systemd scores {systemd}:{checks_differing}"
                ));
            }
        }
        // The breakers: each such unit of this machine's, its wall taken away.
        let named = broken_of(&config);
        if named.is_empty() {
            continue;
        }
        let mut broken = Rootfs::seeded(image.entries().clone()).expect("the image's tree");
        let mut texts = BTreeMap::new();
        for unit in &named {
            let path = InImage::within(WRITTEN, unit);
            let text = contents(&image, &path).unwrap_or_else(|| panic!("{machine}: no {unit}"));
            assert!(
                text.lines().any(|line| line == WALL),
                "{machine}: {unit} holds no {WALL}:\n{text}"
            );
            let without =
                text.lines()
                    .filter(|line| *line != WALL)
                    .fold(String::new(), |mut out, line| {
                        out.push_str(line);
                        out.push('\n');
                        out
                    });
            broken
                .place_unit(
                    path.as_str(),
                    atomos_modulekit::rootfs::Entry::file(without.clone().into_bytes(), 0o644),
                    common::granted(),
                )
                .expect("placed");
            texts.insert(unit.clone(), without);
        }
        let scores_broken = scored(&broken, &named);
        for unit in &named {
            let without = [texts[unit].as_str()];
            let derived = exposure_read(&without, Reading::Offline);
            let intact = &scores
                .get(unit)
                .unwrap_or_else(|| panic!("{machine}: {unit} is not among the units scored"))
                .0;
            let (systemd, checks) = &scores_broken[unit];
            let checks_differing = differing(&without, checks);
            if systemd <= intact || *systemd != derived || !checks_differing.is_empty() {
                differ.push(format!(
                    "{machine}: {unit} without {WALL} derives {derived}, systemd scores \
                     {systemd}, and {intact} with it:{checks_differing}"
                ));
            }
        }
        let observer = named
            .iter()
            .filter(|unit| *unit == atomos_config::schema::networks::OBSERVER_UNIT)
            .count();
        observers += observer;
        places += named.len() - observer;
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
    // Not vacuous: the examples hold both.
    assert!(observers > 0 && places > 0, "{observers} {places}");
}

/// The baseline's wall the breakers of the oracle above take away: a line
/// of every unit of atomos's (`atomos_program_manifest::BASELINE`) that
/// systemd's check weighs at 1000, and that nothing else a unit says
/// implies -- `DynamicUser=`, which the observer's says, implies
/// `ProtectSystem=strict` among others (`unit_patch_contexts`), so a
/// unit without that line scores as it did.
const WALL: &str = "ProtectKernelTunables=yes";

/// The units of `config`'s machine whose scores the oracle above breaks:
/// the observer of the networks kept apart it is a client of, where there
/// is one, and each desktop person's unit of the places of their home --
/// the units of atomos's that held oracles of their own before their
/// ceilings were derived (roadmap M4.116), named as the claims name them
/// (`atomos_config::expectations::hardening`).
fn broken_of(config: &atomos_config::schema::Config) -> Vec<String> {
    let observer = (!config.observed_apart().is_empty())
        .then(|| atomos_config::schema::networks::OBSERVER_UNIT.to_owned());
    let places = config.desktop.iter().flat_map(|desktop| {
        desktop
            .value
            .users
            .iter()
            .map(|person| atomos_config::schema::desktop::places_unit(&person.value))
    });
    observer.into_iter().chain(places).collect()
}

/// Units no image carries, each holding a class of a setting a check of
/// systemd's tells apart -- an account, a boot phase, a list and its
/// inverse, a filter of each kind, an address list, a device policy --
/// beside the walls atomos writes, so that the derivation is held to
/// systemd's score where no example's unit reaches.
const SYNTHETIC: &[&str] = &[
    "",
    "User=nobody\n",
    "User=someone\nSupplementaryGroups=tss\nRemoveIPC=yes\nProtectHome=tmpfs\n\
     ProtectSystem=full\nUMask=0007\n",
    "DynamicUser=yes\nUMask=0002\nKeyringMode=shared\nNotifyAccess=all\nDelegate=yes\n",
    "User=someone\nProtectHome=read-only\nProtectSystem=yes\nUMask=0027\n\
     RootDirectory=/srv/root\n",
    "DefaultDependencies=no\n",
    "SystemCallFilter=~@mount @swap\nSystemCallArchitectures=native x86\n",
    "SystemCallFilter=~@module @raw-io @reboot @debug @obsolete @cpu-emulation\n",
    "SystemCallFilter=~@privileged\nSystemCallFilter=@clock\n",
    "SystemCallFilter=@debug @obsolete @cpu-emulation @swap\n",
    "SystemCallFilter=@system-service @clock @mount\nSystemCallFilter=~@privileged\n",
    "SystemCallFilter=@system-service\nSystemCallFilter=~@privileged @resources\n\
     SystemCallFilter=chroot\n",
    "RestrictAddressFamilies=~AF_PACKET AF_INET\nRestrictNamespaces=~user net\n",
    "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_ALG\nRestrictNamespaces=user pid\n",
    "IPAddressDeny=any\nIPAddressAllow=localhost\n",
    "IPAddressDeny=0.0.0.0/0\nIPAddressDeny=::/0\nIPAddressAllow=127.0.0.1\n",
    "RestrictAddressFamilies=~AF_PACKET AF_ALG\n",
    "RestrictAddressFamilies=none\nRestrictAddressFamilies=~AF_PACKET\n",
    "SystemCallArchitectures=native\nSystemCallArchitectures=native\n\
     RestrictNamespaces=user\nRestrictNamespaces=pid\n",
    "SystemCallFilter=@system-service\nSystemCallFilter=~@setuid bpf\n",
    "Delegate=\nPrivateTmp=\nNoNewPrivileges=maybe\nDevicePolicy=\n",
    "DevicePolicy=closed\nLoadCredentialEncrypted=a:/k\nLoadCredentialEncrypted=\n",
    "PrivateTmp=yes\nPrivateTmp=\nNoNewPrivileges=yes\nNoNewPrivileges=\n\
     ProtectControlGroups=private\n",
    "IPAddressDeny=any\nIPAddressAllow=10.0.0.0/8\n",
    "IPAddressDeny=0.0.0.0/0\nIPIngressFilterPath=/sys/fs/bpf/a\n",
    "DevicePolicy=strict\nDeviceAllow=/dev/null rw\nProtectProc=noaccess\nProcSubset=pid\n",
    "PrivateDevices=yes\nProtectClock=yes\nProtectKernelModules=yes\nProtectKernelLogs=yes\n",
    "DevicePolicy=closed\nProtectProc=ptraceable\n",
    "CapabilityBoundingSet=~CAP_SYS_ADMIN CAP_SETUID\nAmbientCapabilities=CAP_NET_RAW\n",
    "CapabilityBoundingSet=CAP_KILL\nCapabilityBoundingSet=CAP_BPF CAP_WAKE_ALARM\n",
    "PrivateTmp=disconnected\nPrivateUsers=self\nPrivateNetwork=yes\nPrivateMounts=yes\n\
     ProtectControlGroups=yes\nProtectKernelTunables=yes\nProtectHostname=yes\n\
     LockPersonality=yes\nMemoryDenyWriteExecute=yes\nNoNewPrivileges=yes\n\
     RestrictRealtime=yes\nRestrictSUIDSGID=yes\n",
];

/// Verifies: STD-SEC-32. Requirement: the derivation reads every class of
/// setting a check of systemd's tells apart as systemd does, beyond what
/// the examples' units say. Technique: equivalence partitioning, a unit of
/// each class ([`SYNTHETIC`]). Oracle: `systemd-analyze security
/// --offline`, systemd 257's own score.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_scores_a_unit_of_each_class_as_the_derivation_does() {
    let mut image = Rootfs::new();
    let mut asked = Vec::new();
    for (at, settings) in SYNTHETIC.iter().enumerate() {
        let (unit_section, service) = match settings.strip_prefix("DefaultDependencies=no\n") {
            Some(rest) => ("DefaultDependencies=no\n", rest),
            None => ("", *settings),
        };
        let name = format!("atomos-class-{at}.service");
        let text = format!("[Unit]\n{unit_section}\n[Service]\nExecStart=/usr/bin/true\n{service}");
        // Placed as the unit builder places a unit, holding its grant.
        image
            .place_unit(
                &format!("/{WRITTEN}/{name}"),
                atomos_modulekit::rootfs::Entry::file(text.into_bytes(), 0o644),
                common::granted(),
            )
            .expect("placed");
        asked.push(name);
    }
    let scores = scored(&image, &asked);
    let mut differ = Vec::new();
    for name in &asked {
        let text = contents(&image, &InImage::within(WRITTEN, name)).expect("written");
        let derived = exposure_read(&[&text], Reading::Offline);
        let (systemd, checks) = &scores[name];
        let checks_differing = differing(&[&text], checks);
        if *systemd != derived || !checks_differing.is_empty() {
            differ.push(format!(
                "{name} derives {derived}, systemd scores {systemd}:{checks_differing}\n{text}"
            ));
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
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

/// Verifies: STD-SEC-77. Requirement: no unit that loads a credential from
/// a keyring starts before the keyring answers. Technique: every
/// example's every machine, as above. Oracle: the image audit's twelfth
/// rule, `audit::every_credential_after_its_giver`, which every build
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

/// Verifies: REQ-RESOURCE-51. Technique: partition -- a step with the
/// kubelet's keys, and one without. Oracle: decision 0148 and M5.180 (a
/// member's kubelet keys are the cluster's, no hardening of §12): the
/// file's header says so where they are, and only there.
#[test]
fn a_member_s_kubelet_keys_are_said_to_be_the_kubelet_s_in_their_file() {
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let written = |cluster: &[(&str, &str)]| {
        let mut image = common::image();
        let step = cluster.iter().fold(
            Step::new(
                atomos_modules::hardening::ID,
                "harden the kernel",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .with("forwards", "true")
            .with("ptrace_scope", "2")
            .with("udisks", "false")
            .with("seated", "false"),
            |step, (key, value)| step.with(format!("cluster:{key}"), *value),
        );
        atomos_modules::hardening::Hardening
            .run(
                &step,
                &mut Build {
                    image: &mut image,
                    sources: &common::nothing_to_read(),
                    sandbox: &common::sandboxes::Nothing,
                    written: &atomos_modulekit::written::Written::default(),
                },
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        text(&image, "/etc/sysctl.d/90-atomos.conf")
    };
    let member = written(&[("vm.overcommit_memory", "1"), ("kernel.panic", "10")]);
    assert!(
        member.starts_with(
            "# Written by atomos: §12, which is not a block in the configuration; and, a member \
             of a cluster, what the kubelet holds the kernel to and no huge page, which no \
             control group could bound there (decision 0148, M5.180).\n"
        ),
        "{member}"
    );
    assert!(member.contains("\nvm.overcommit_memory = 1\n"), "{member}");
    let alone = written(&[]);
    assert!(
        alone.starts_with("# Written by atomos: §12, which is not a block in the configuration.\n"),
        "{alone}"
    );
    assert!(!alone.contains("0148"), "{alone}");
}

// --- emergency and rescue mode (D-20261226-1715) ------------------------

/// systemd's units of emergency and rescue mode, as Debian's `systemd`
/// 257.13 ships them, cut to what is read of them: what the drop-ins are
/// laid over.
const SHIPPED_MODES: [(&str, &str); 2] = [
    (
        "/usr/lib/systemd/system/emergency.service",
        "[Service]\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell emergency\n\
         Type=idle\nStandardInput=tty-force\nStandardOutput=inherit\n",
    ),
    (
        "/usr/lib/systemd/system/rescue.service",
        "[Service]\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell rescue\n\
         Type=idle\nStandardInput=tty-force\nStandardOutput=inherit\n",
    ),
];

/// `image` with systemd's units of the two modes beside what the modules
/// wrote, but for the files at `taken` -- laid and taken past the tree's
/// writers, as the package and a module's change would leave them, since
/// systemd's directories are the unit builder's and the packages' -- judged
/// by the image's audit of its consoles: each unit read as systemd reads
/// it, every drop-in over it in the order of their names.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn the_modes_as_systemd_reads_them(image: Rootfs, taken: &[&str]) -> Result<(), String> {
    let mut entries = image.into_entries();
    for (path, contents) in SHIPPED_MODES {
        entries.insert(
            path.trim_start_matches('/').to_owned(),
            atomos_modulekit::rootfs::Entry::file(contents, 0o644),
        );
    }
    for path in taken {
        assert!(
            entries.remove(path.trim_start_matches('/')).is_some(),
            "{path} is there to take"
        );
    }
    let image = Rootfs::seeded(entries).expect("the image's tree");
    atomos_engine::audit::every_console_is_declared(&image)
        .map_err(|refused| atomos_error::said(&refused))
}

/// Verifies: REQ-LOGIN-169, REQ-BOOT-229 -- emergency and rescue mode say
/// what failed, the version and the step a person can take, and invite no
/// login (D-20261226-1715, the brief emergencywords). Technique: every example
/// machine; breaker, the drop-in taken away. Oracle: the image's audit of
/// its consoles over systemd's own units, `atomos_config::expectations`'
/// `EMERGENCY_RUNS` and `RESCUE_RUNS`.
#[test]
fn every_example_s_emergency_and_rescue_mode_run_atomos_init_s_message() {
    use atomos_config::expectations::{EMERGENCY_RUNS, MESSAGE_DROP_IN, RESCUE_RUNS};
    use atomos_modules::hardening::{MESSAGES, message_drop_in};

    assert_eq!(
        MESSAGES,
        [
            ("emergency.service", EMERGENCY_RUNS),
            ("rescue.service", RESCUE_RUNS)
        ]
    );
    let machines = common::every_example_machine();
    for machine in &machines {
        let (_, image) = common::example(machine);
        for (unit, runs) in MESSAGES {
            let path = message_drop_in(unit);
            assert_eq!(
                path,
                format!("/etc/systemd/system/{unit}.d/{MESSAGE_DROP_IN}.conf")
            );
            let written = text(&image, &path);
            assert!(
                written.ends_with(&format!(
                    "[Service]\nExecStart=\nExecStart={}\n",
                    runs.join(" ")
                )),
                "{machine}: {path}:\n{written}"
            );
        }
        the_modes_as_systemd_reads_them(image, &[])
            .unwrap_or_else(|why| panic!("{machine}: {why}"));
    }
    // Breaker: without the drop-in, the mode runs systemd's
    // `systemd-sulogin-shell`, which the audit refuses.
    let (_, image) = common::example(&machines[0]);
    let why = the_modes_as_systemd_reads_them(image, &[&message_drop_in("emergency.service")])
        .expect_err("refused");
    assert!(
        why.contains("emergency.service")
            && why.contains("systemd-sulogin-shell")
            && why.contains("D-20261226-1715"),
        "{why}"
    );
}

/// The units of `image` that take what is typed at a console, as their text
/// says it, and are not ordered after the keymap's loader: each by its file
/// under `/etc/systemd/system`. Read from the unit and its drop-ins as
/// systemd merges them, independently of the builder's own rule: a unit
/// asks where it may write the password agents' questions -- the directory
/// or one above it, among its `ReadWritePaths=` or bound to write into a
/// `/run` of its own (`BindPaths=`, decision 0327) --, reads the serial line
/// (`DeviceAllow=/dev/ttyS0`) or holds a conversation on its terminal, its
/// standard input and output both the terminal (`StandardInput=tty...`,
/// `StandardOutput=tty`) -- a compositor's console's holder takes its
/// terminal to hold it, and says nothing there;
/// and systemd's console agent is one wherever any unit asks the agents.
/// With every such unit found.
fn unordered_after_the_keymap(image: &Rootfs) -> (Vec<String>, Vec<String>) {
    use atomos_modules::systemd::{CONSOLE_AGENT, KEYMAP_LOADED};
    use atomos_program_manifest::PASSWORD_QUESTIONS;
    const UNITS: &str = "etc/systemd/system/";
    let text_of = |path: &str| -> Option<String> {
        match &image.entries().get(path)?.content {
            atomos_modulekit::rootfs::Content::File(bytes) => {
                Some(String::from_utf8_lossy(bytes).into_owned())
            }
            _ => None,
        }
    };
    // A unit's text with every drop-in of its own over it.
    let merged = |unit: &str| -> String {
        let mut text = text_of(&format!("{UNITS}{unit}")).unwrap_or_default();
        let drop_ins = format!("{UNITS}{unit}.d/");
        for (path, _) in image.entries().range(drop_ins.clone()..) {
            if !path.starts_with(&drop_ins) {
                break;
            }
            text.push('\n');
            text.push_str(&text_of(path).unwrap_or_default());
        }
        text
    };
    let values = |text: &str, directive: &str| -> Vec<String> {
        let prefix = format!("{directive}=");
        text.lines()
            .filter_map(|line| line.strip_prefix(&prefix))
            .flat_map(|value| {
                value
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    let asks_the_agents = |text: &str| {
        values(text, "ReadWritePaths")
            .iter()
            .chain(&values(text, "BindPaths"))
            .any(|path| {
                let path = path.trim_start_matches('-').trim_end_matches('/');
                PASSWORD_QUESTIONS == path || PASSWORD_QUESTIONS.starts_with(&format!("{path}/"))
            })
    };
    let mut takers = Vec::new();
    let mut agents_asked = false;
    for (path, entry) in image.entries() {
        let Some(unit) = path.strip_prefix(UNITS) else {
            continue;
        };
        if unit.contains('/')
            || !unit.ends_with(".service")
            || !matches!(entry.content, atomos_modulekit::rootfs::Content::File(_))
        {
            continue;
        }
        let text = merged(unit);
        let asks = asks_the_agents(&text);
        agents_asked |= asks;
        if asks
            || values(&text, "DeviceAllow")
                .iter()
                .any(|device| device == "/dev/ttyS0")
            || (values(&text, "StandardInput")
                .iter()
                .any(|input| input.starts_with("tty"))
                && values(&text, "StandardOutput")
                    .iter()
                    .any(|output| output.starts_with("tty")))
        {
            takers.push((unit.to_owned(), text));
        }
    }
    if agents_asked {
        takers.push((CONSOLE_AGENT.to_owned(), merged(CONSOLE_AGENT)));
    }
    let found = takers.iter().map(|(unit, _)| unit.clone()).collect();
    let unordered = takers
        .into_iter()
        .filter(|(_, text)| {
            !values(text, "After")
                .iter()
                .any(|unit| unit == KEYMAP_LOADED)
        })
        .map(|(unit, _)| unit)
        .collect();
    (unordered, found)
}

/// The units that may take what is typed at a machine's console, each with
/// why: what asks a person for the vault's passphrase, where a machine's
/// vault opens by it (`vault.unlock: passphrase`, until roadmap M20.4 takes
/// that way away), the two agents that show the questions others ask and
/// ask none of their own, and a kiosk's text program, which is the
/// session the image shows and no question of its start. No machine's start
/// asks for anything else -- a PIN least of all (D-20261230-0009).
fn may_ask_at_a_console(unit: &str) -> bool {
    [
        "atomos-keyring.service",
        atomos_config::schema::vault::EARLY_UNIT,
        "atomos-ask-password-serial.service",
        atomos_modules::systemd::CONSOLE_AGENT,
    ]
    .contains(&unit)
        || unit.strip_suffix(".service") == Some(atomos_config::schema::kiosk::PROGRAM_UNIT)
}

/// Verifies: REQ-VAULT-357. Technique: exhaustive over every example's
/// every machine, and a breaker. Oracle: D-20261230-0009 (the owner,
/// 2026-12-30: no machine's start asks for a PIN, and no setting makes it
/// ask), read through systemd.unit(5) and systemd.exec(5) as
/// [`unordered_after_the_keymap`] reads a unit. Every unit of an example's
/// image that takes what is typed at a console is one
/// [`may_ask_at_a_console`] names: the vault's passphrase's, the agents'
/// and a kiosk's text program. The initramfs holds `atomos-init` and the
/// kernel modules alone (atomos-engine's `initrd` tests), so no question is
/// asked before these units start. A unit planted to ask the password agents
/// for a start PIN is found by the same reading and is no unit that may
/// ask.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn no_unit_of_an_example_asks_at_a_console_but_for_the_vault_s_passphrase() {
    for machine in &common::every_example_machine() {
        let (_, image) = common::example_in(machine, with_the_packages_groups());
        let (_, found) = unordered_after_the_keymap(&image);
        let others: Vec<&String> = found
            .iter()
            .filter(|unit| !may_ask_at_a_console(unit))
            .collect();
        assert_eq!(others, Vec::<&String>::new(), "{machine}");
    }
    // The breaker: a unit that asks the password agents for a start PIN,
    // laid past the tree's writers as a hand would lay it, is found and is
    // none that may ask.
    let (_, image) = common::example_in("studio/intranet.atomos.yaml", with_the_packages_groups());
    let planted = "atomos-start-pin.service";
    let mut entries = image.entries().clone();
    entries.insert(
        format!("etc/systemd/system/{planted}"),
        atomos_modulekit::rootfs::Entry::file(
            format!(
                "[Unit]\nDescription=Asks for the start PIN\nAfter={}\n\n[Service]\n\
                 ReadWritePaths={}\n",
                atomos_modules::systemd::KEYMAP_LOADED,
                atomos_program_manifest::PASSWORD_QUESTIONS
            ),
            0o644,
        ),
    );
    let broken = Rootfs::seeded(entries).expect("the image's tree");
    let (_, found) = unordered_after_the_keymap(&broken);
    let others: Vec<&String> = found
        .iter()
        .filter(|unit| !may_ask_at_a_console(unit))
        .collect();
    assert_eq!(others, [planted]);
}

/// Verifies: REQ-VAULT-352. Technique: exhaustive. Oracle: relation.
/// S9 of the clarity review's fifth round: every unit of an
/// example's image that asks a person at a console, or reads what is
/// typed -- the keyring's and the early key's prompts, the serial line's
/// agent, systemd's console agent, a kiosk's text session -- starts after
/// the console's keymap is loaded, by an edge, never by timing. Technique:
/// every example's every machine, each unit with its drop-ins read as
/// systemd merges them; and its breakers, the edge taken out of the
/// keyring's unit of the example that asks for a passphrase and the
/// drop-in over the console agent taken away, which the same reading
/// finds. Oracle: systemd.unit(5) -- `After=` orders a start
/// -- and the loader's one name, `systemd::KEYMAP_LOADED`.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn every_unit_an_example_asks_at_a_console_with_starts_after_the_keymap_is_loaded() {
    for machine in &common::every_example_machine() {
        let (_, image) = common::example_in(machine, with_the_packages_groups());
        let (unordered, _) = unordered_after_the_keymap(&image);
        assert_eq!(unordered, Vec::<String>::new(), "{machine}");
    }
    // Not vacuous: the studio's intranet asks for its vault's passphrase --
    // its keyring, its early key where its first pool is encrypted, the
    // serial line's agent and systemd's console agent are each found.
    let (_, image) = common::example_in("studio/intranet.atomos.yaml", with_the_packages_groups());
    let early = atomos_config::schema::vault::EARLY_UNIT;
    let mut asking = vec![
        "atomos-ask-password-serial.service",
        "atomos-keyring.service",
        "systemd-ask-password-console.service",
    ];
    if image.exists(&format!("/etc/systemd/system/{early}")) {
        asking.push(early);
    }
    asking.sort_unstable();
    let (_, mut found) = unordered_after_the_keymap(&image);
    found.sort_unstable();
    assert_eq!(found, asking);

    // The breakers: the edge taken out of the keyring's `After=`, and the
    // drop-in over systemd's console agent taken away, are each found.
    let path = "/etc/systemd/system/atomos-keyring.service";
    let loader = format!(" {}", atomos_modules::systemd::KEYMAP_LOADED);
    let unit: String = text(&image, path)
        .lines()
        .map(|line| {
            if line.starts_with("After=") {
                format!("{}\n", line.replacen(&loader, "", 1))
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    assert_ne!(
        unit,
        text(&image, path),
        "the keyring's edge is there to take"
    );
    // Past the tree's writers, as a hand would change it: systemd's
    // directories are the unit builder's.
    let mut entries = image.entries().clone();
    entries.insert(
        path.trim_start_matches('/').to_owned(),
        atomos_modulekit::rootfs::Entry::file(unit, 0o644),
    );
    let broken = Rootfs::seeded(entries).expect("the image's tree");
    assert_eq!(
        unordered_after_the_keymap(&broken).0,
        ["atomos-keyring.service"]
    );
    // Every service that asks lays one; all of them taken away.
    let laid: Vec<String> = image
        .entries()
        .keys()
        .filter(|path| path.contains("/systemd-ask-password-console.service.d/20-atomos-keymap-"))
        .map(|path| format!("/{}", path.trim_start_matches('/')))
        .collect();
    assert!(
        !laid.is_empty(),
        "the console agent's drop-ins are there to take"
    );
    let mut entries = image.entries().clone();
    for path in &laid {
        assert!(
            entries.remove(path.trim_start_matches('/')).is_some(),
            "{path} is there to take"
        );
    }
    let unlaid = Rootfs::seeded(entries).expect("the image's tree");
    assert_eq!(
        unordered_after_the_keymap(&unlaid).0,
        ["systemd-ask-password-console.service"]
    );
}

/// Verifies: REQ-RESOURCE-70. Technique: scenario -- an image atomos's own
/// modules build, as they build it, and then with a second module's file
/// of `sysctl.d`, laid by the system file module from its declared
/// resource, setting a key the hardening sets to another value. Oracle:
/// decision 0276 point 6 (atomos's own modules meet nowhere; two of
/// atomos's own holders setting one key two ways is atomos's defect, the
/// image refused naming both) and the run's record (each file by the step
/// whose module wrote it).
#[test]
fn a_second_module_s_value_of_a_key_the_hardening_sets_is_told_by_the_run_s_record() {
    use atomos_engine::kernel_set;
    use atomos_modulekit::module::ModuleId;
    use atomos_modules::systemfile;

    let built = common::built("");
    let notes =
        kernel_set::the_run_sets_the_kernel_as_declared(&built.plan, &built.report, &built.image)
            .unwrap_or_else(|carries| panic!("{}", atomos_error::said(&carries)));
    assert_eq!(
        notes,
        Vec::new(),
        "atomos's own modules set the kernel one way"
    );

    let late = ModuleId::new("late");
    let mut image = built.image;
    systemfile::install_kernel(
        &mut image,
        late,
        (atomos_composition::ResourceKind::Sysctl, "95-late"),
        "a later module's value of a key the hardening sets",
        &[systemfile::parameter(late, "fs.suid_dumpable", "2")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))],
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let laid: std::collections::BTreeSet<String> = ["etc/sysctl.d/95-late.conf".to_owned()].into();
    let writers = kernel_set::writers(
        built
            .plan
            .steps
            .iter()
            .map(|step| step.module.word())
            .zip(&built.report.wrote)
            .chain([("late", &laid)]),
    );
    match kernel_set::the_kernel_is_set_as_declared(&image, &writers) {
        Err(atomos_engine::audit::Carries::KernelSetTwoWays { findings }) => assert_eq!(
            findings,
            "/etc/sysctl.d/95-late.conf (the late module's) takes effect over \
             /etc/sysctl.d/90-atomos.conf (the hardening module's) at sysctl:fs.suid_dumpable"
        ),
        other => panic!("not refused as set two ways: {other:?}"),
    }
}

// --- new hardware at a locked machine ----------------------------------

/// Verifies: REQ-PERIPHERAL-20, decision 0310 ("The unit"; "The service dies"), the coordinator's
/// ruling of 2026-12-24 03:21. Technique: equivalence partitioning -- a machine nobody sits at and
/// one with a person's session. Oracle: the decision's list of what the unit is: started where the
/// kernel holds new USB devices, in a network namespace of its own, root with no capability and no
/// device, the system bus's and the readiness's sockets alone of `/run`, kept out of the
/// out-of-memory killer's reach, its runtime directory kept until the machine stops, started again
/// at once and, failed for good, the unit that opens every gate; each under its own `AppArmor`
/// profile, enforced (D-20261230-0038-3), and `usbcore`'s paths named as paths that may not be
/// there (attack-r27's second finding).
#[test]
fn every_image_carries_the_admission_service_started_where_the_kernel_holds_new_devices() {
    let unit_at = |image: &Rootfs, name: &str| text(image, &format!("/etc/systemd/system/{name}"));
    let server = build("", &Nothing);
    let desk = build(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n",
        &common::sandboxes::Recording::default(),
    );
    for (image, start) in [
        (&server, "ExecStart=/usr/lib/atomos/atomos-hotplug serve\n"),
        (
            &desk,
            "ExecStart=/usr/lib/atomos/atomos-hotplug serve --seat seat0\n",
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
            "PrivatePIDs=yes\n",
            // Its stop answered by its own reading of SIGTERM (§12b).
            "X-AtomosStopAnswered=atomos-hotplug blocks SIGTERM and reads it from a signal \
             descriptor of its own",
            "RuntimeDirectory=atomos-hotplug\n",
            "RuntimeDirectoryPreserve=yes\n",
            "RuntimeDirectoryMode=0700\n",
            // The probe `usbcore`'s, not there on a machine without a USB
            // controller (attack-r27's second finding).
            "ReadWritePaths=/sys/devices -/sys/bus/usb/drivers_probe\n",
            "ReadOnlyPaths=-/sys/bus/usb/devices /usr/lib/modules\n",
            "TasksMax=4\n",
            // Under its own profile, enforced, loaded before it starts by
            // the one loader, which loads its opening's with it
            // (D-20261230-0038-3, D-20261230-1133).
            "AppArmorProfile=atomos-hotplug\n",
            "Wants=atomos-apparmor-profiles.service\n",
            "After=atomos-apparmor-profiles.service\n",
            "TemporaryFileSystem=/run\n",
            "BindReadOnlyPaths=/run/systemd/notify\n",
            "BindReadOnlyPaths=/run/dbus\n",
            "OOMScoreAdjust=-1000\n",
            "RestrictAddressFamilies=AF_UNIX AF_NETLINK\n",
            "PrivateNetwork=yes\n",
            "CapabilityBoundingSet=\n",
            "PrivateDevices=yes\n",
        ] {
            assert!(unit.contains(wanted), "{wanted:?} in:\n{unit}");
        }
        let opening = unit_at(image, "atomos-hotplug-open.service");
        for wanted in [
            "ExecStart=/usr/lib/atomos/atomos-hotplug open\n",
            "ConditionKernelCommandLine=usbcore.authorized_default=0\n",
            "Type=oneshot\n",
            "ReadWritePaths=/sys/devices -/sys/bus/usb/drivers_probe \
             -/sys/module/usbcore/parameters/authorized_default\n",
            "ReadOnlyPaths=-/sys/bus/usb/devices\n",
            "AppArmorProfile=atomos-hotplug-open\n",
            "Wants=atomos-apparmor-profiles.service\n",
            "After=atomos-apparmor-profiles.service\n",
            "BindReadOnlyPaths=-/run/atomos-hotplug\n",
            "StandardError=journal+console\n",
            "RestrictAddressFamilies=none\n",
            "CapabilityBoundingSet=\n",
        ] {
            assert!(opening.contains(wanted), "{wanted:?} in:\n{opening}");
        }
    }
}

/// Verifies: decision 0310 ("The unit"), the review of admissionport
/// (finding 4). Requirement: the admission service and its opening are held
/// under ceilings that are their scores and the room a systemd update moving
/// a weight needs, no more -- a ceiling far above the score lets a
/// regression that adds weight pass `hardening:confined/<unit>`. Technique:
/// an oracle, systemd's own measure of each unit as the build writes it.
/// Oracle: `systemd-analyze security --offline`: each under the ceiling
/// its unit says (`X-AtomosExposure=`, derived from its walls), and no more
/// than three tenths under it.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_admission_units_just_under_their_ceilings() {
    use expectations::{ADMISSION_UNIT, OPENING_UNIT};
    let image = build("", &Nothing);
    for unit in [ADMISSION_UNIT, OPENING_UNIT] {
        let unit = format!("{unit}.service");
        let ceiling = atomos_modules::systemd::exposure::said(&text(
            &image,
            &format!("/etc/systemd/system/{unit}"),
        ))
        .unwrap_or_else(|| panic!("{unit} says its ceiling"))
        .0;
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
            ceiling.saturating_sub(tenths) <= 3,
            "{unit} scores {tenths} tenths, {ceiling} its ceiling: more room than an update needs"
        );
    }
}
