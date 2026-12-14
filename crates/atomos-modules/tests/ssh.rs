// SPDX-License-Identifier: Apache-2.0

//! Remote access, off unless it was asked for — and narrow when it was.
//!
//! Most of what this module does is *take away*, which is the half a test has
//! to carry: a package that installed cleanly and left a shared host key
//! behind looks exactly like one that did not.

mod common;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::material::Generated;
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::sources::Sources;

use common::files::text;

/// A sandbox that leaves behind what `openssh-server` leaves behind.
///
/// The two things that matter are what the maintainer script produced — a set
/// of host keys, made here in the sandbox — and the program behind the SFTP
/// subsystem. A test against a sandbox that installed nothing would prove
/// nothing about either.
///
/// With `scripts`, what Debian's scripts do besides: dpkg records the package
/// and the units it ships, and its script enables both of them, with
/// deb-systemd-helper's record of each (Q-398).
#[derive(Default)]
struct OpensshPackaging {
    asked: Mutex<Vec<String>>,
    scripts: bool,
}

/// The units openssh-server ships whose starting the `ssh` module decides,
/// each with the target its script enables it for.
const PACKAGED_UNITS: [(&str, &str); 2] = [
    ("ssh.service", "multi-user.target"),
    ("sshd-keygen.service", "multi-user.target"),
];

impl Sandbox for OpensshPackaging {
    fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
        Some(&common::sandboxes::Chooses)
    }

    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        let mut asked = self.asked.lock().expect("nothing else holds it");
        let handed = common::sandboxes::handed(commands);
        let installing_ssh = handed.iter().any(|name| name == "openssh-server");
        asked.extend(handed);

        let mut entries = image.entries().clone();
        if installing_ssh {
            for directory in ["etc/ssh", "usr/lib", "usr/lib/openssh"] {
                entries
                    .entry(directory.to_owned())
                    .or_insert_with(|| Entry::directory(0o755));
            }
            for key in [
                "etc/ssh/ssh_host_ed25519_key",
                "etc/ssh/ssh_host_ed25519_key.pub",
                "etc/ssh/ssh_host_rsa_key",
                "etc/ssh/ssh_host_rsa_key.pub",
            ] {
                entries.insert(key.to_owned(), Entry::file("made in the sandbox", 0o600));
            }
            entries.insert(
                "usr/lib/openssh/sftp-server".to_owned(),
                Entry::file("ELF", 0o755),
            );
            entries.insert(
                "etc/ssh/sshd_config".to_owned(),
                Entry::file("Include /etc/ssh/sshd_config.d/*.conf\n", 0o644),
            );
        }
        if installing_ssh && self.scripts {
            debians_scripts(image, &mut entries);
        }
        image
            .undergo(&[], entries.into_iter().collect())
            .expect("a tree the image can hold");
        Ok(())
    }

    fn facility(&self) -> Option<&dyn atomos_modulekit::facility::Facility> {
        Some(&common::sandboxes::StandIn)
    }
}

/// What dpkg and openssh-server's script leave in `entries`, of `image`: the
/// package installed, the units it ships listed as its, and each of
/// [`PACKAGED_UNITS`] enabled, deb-systemd-helper's record beside the link.
fn debians_scripts(image: &Rootfs, entries: &mut BTreeMap<String, Entry>) {
    use std::fmt::Write as _;
    let record = "var/lib/systemd/deb-systemd-helper-enabled";
    let mut put = |path: &str, entry: Entry| {
        let mut parent = std::path::Path::new(path).parent();
        while let Some(directory) = parent.filter(|directory| !directory.as_os_str().is_empty()) {
            entries
                .entry(directory.display().to_string())
                .or_insert_with(|| Entry::directory(0o755));
            parent = directory.parent();
        }
        entries.insert(path.to_owned(), entry);
    };
    let status = format!(
        "{}\nPackage: openssh-server\nStatus: install ok installed\nVersion: 1:10.0p1-7\n",
        String::from_utf8_lossy(image.read("/var/lib/dpkg/status").unwrap_or_default())
    );
    put("var/lib/dpkg/status", Entry::file(status, 0o644));
    let listed = PACKAGED_UNITS
        .iter()
        .fold(String::new(), |mut listed, (unit, _)| {
            let _ = writeln!(listed, "/usr/lib/systemd/system/{unit}");
            listed
        });
    put(
        "var/lib/dpkg/info/openssh-server.list",
        Entry::file(listed, 0o644),
    );
    for (unit, target) in PACKAGED_UNITS {
        let link = format!("etc/systemd/system/{target}.wants/{unit}");
        put(
            &format!("usr/lib/systemd/system/{unit}"),
            Entry::file("[Unit]\n", 0o644),
        );
        put(
            &format!("{record}/{unit}.dsh-also"),
            Entry::file(format!("/{link}\n"), 0o644),
        );
        put(
            &format!("{record}/{target}.wants/{unit}"),
            Entry::file("", 0o644),
        );
        put(
            &link,
            Entry {
                content: Content::Symlink(format!("/usr/lib/systemd/system/{unit}")),
                ..Entry::file("", 0o777)
            },
        );
    }
}

/// A machine with two accounts and one way in.
///
/// `archivist` is the point of the second one: an account that exists, is not in
/// the block, and therefore cannot log in. It carries no keys, because
/// declaring keys for an account nothing lets in is itself a contradiction the
/// check step refuses -- which is the same rule seen from the other side.
const GRANTED: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    \
                       role: provider\n  - network: wan\ndns:\n  upstream: [9.9.9.9, \
                       149.112.112.112]\nusers:\n  - name: nick\n  - name: \
                       archivist\nssh:\n  reachable_from: [private]\n  users:\n    - user: \
                       nick\n      keys:\n        - ssh-ed25519 \
                       AAAAC3NzaC1lZDI1NTE5AAAAIExample nick@x\n";

/// The same machine, without the block -- and so without the keys either.
const WITHOUT: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    \
                       role: provider\nusers:\n  - name: nick\n";

/// The project every machine here is of: its domain, the network the
/// machine runs, and the one it goes out by.
const PROJECT: &str = "domain: home.arpa\nnetworks:\n  - name: private\n    range: \
                       192.168.10.0/24\n    vlan: 10\n  - name: wan\n    internet: exposed\n";

const CONFIGURATION: &str = "/etc/ssh/sshd_config.d/10-atomos.conf";

// --- off unless asked for ----------------------------------------------

#[test]
fn a_machine_that_did_not_ask_for_ssh_does_not_get_it() {
    // Not the package, not the configuration, not the step. An account with
    // keys on it is not a request: access is declared or it does not exist.
    let sandbox = OpensshPackaging::default();
    let image = common::build_on(PROJECT, WITHOUT, &sandbox);

    assert!(!image.exists(CONFIGURATION));
    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(
        !asked.contains(&"openssh-server".to_owned()),
        "and nothing installed it: {asked:?}"
    );

    let config = common::on(PROJECT, WITHOUT);
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    assert_eq!(
        plan::steps_of(&plan, "ssh"),
        Vec::<&atomos_engine::plan::Planned>::new()
    );
}

#[test]
fn a_machine_that_did_ask_installs_it_and_starts_it() {
    let sandbox = OpensshPackaging::default();
    let image = common::build_on(PROJECT, GRANTED, &sandbox);

    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(asked.contains(&"openssh-server".to_owned()), "{asked:?}");
    assert_eq!(
        image
            .entry("/etc/systemd/system/multi-user.target.wants/ssh.service")
            .expect("enabled")
            .content,
        Content::Symlink("/usr/lib/systemd/system/ssh.service".to_owned())
    );
}

#[test]
fn openssh_server_s_units_are_not_noticed_where_the_ssh_module_runs_them() {
    // Q-398: a unit a plain package brought and the build left disabled is
    // said once -- but never where a module of the configuration decides it.
    // openssh-server named in `packages` beside the `ssh` block: the module
    // runs `ssh.service` and `sshd-keygen.service`, and nothing is said.
    let noticed = |source: &str| -> Vec<String> {
        let config = common::on(PROJECT, source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        let sandbox = OpensshPackaging {
            scripts: true,
            ..OpensshPackaging::default()
        };
        let image = common::build_config(&config, &sandbox);
        atomos_engine::disabled::notices(&config, &plan, &registry, &image)
            .into_iter()
            .map(|notice| {
                assert_eq!(notice.id(), "package-unit-disabled");
                notice.text
            })
            .collect()
    };
    let named = "packages: [openssh-server]\n";
    assert_eq!(noticed(&format!("{GRANTED}{named}")), Vec::<String>::new());
    // Its counterpart: the package alone, no `ssh` block, and each of its
    // units is said, naming the module that would run it.
    let said = noticed(&format!("{WITHOUT}{named}"));
    assert_eq!(said.len(), PACKAGED_UNITS.len(), "{said:?}");
    for (unit, _) in PACKAGED_UNITS {
        assert!(
            said.contains(&format!(
                "openssh-server brings {unit}; it is left disabled -- the `ssh` module runs it"
            )),
            "{said:?}"
        );
    }
}

// --- what it says ------------------------------------------------------

#[test]
fn keys_are_the_only_way_in() {
    let sandbox = OpensshPackaging::default();
    let written = text(&common::build_on(PROJECT, GRANTED, &sandbox), CONFIGURATION);

    for line in [
        "PubkeyAuthentication yes",
        "AuthenticationMethods publickey",
        "PasswordAuthentication no",
        "KbdInteractiveAuthentication no",
        "PermitEmptyPasswords no",
        // One file of keys, the one `users` writes: not `authorized_keys2`.
        "AuthorizedKeysFile .ssh/authorized_keys\n",
        "PermitRootLogin no",
    ] {
        assert!(written.contains(line), "{line} is missing:\n{written}");
    }
}

#[test]
fn nothing_is_carried_through_the_connection_but_the_session() {
    // A forwarded port is a way into a network for something that was only
    // allowed a shell.
    let sandbox = OpensshPackaging::default();
    let written = text(&common::build_on(PROJECT, GRANTED, &sandbox), CONFIGURATION);

    for line in [
        "AllowTcpForwarding no",
        "AllowAgentForwarding no",
        "AllowStreamLocalForwarding no",
        "GatewayPorts no",
        "PermitTunnel no",
        "X11Forwarding no",
        "PermitUserEnvironment no",
        "DisableForwarding yes",
        "GSSAPIAuthentication no",
        "HostbasedAuthentication no",
        "IgnoreRhosts yes",
        "UsePAM yes",
        "MaxStartups 10:30:60",
        "PerSourcePenalties yes",
        "LogLevel VERBOSE",
        "Compression no",
    ] {
        assert!(written.contains(line), "{line} is missing:\n{written}");
    }
}

#[test]
fn the_algorithms_are_written_out_rather_than_left_to_the_distribution() {
    // "Whatever this build of OpenSSH defaults to" is not something anybody
    // can check, and it is not the same on two distributions.
    let sandbox = OpensshPackaging::default();
    let written = text(&common::build_on(PROJECT, GRANTED, &sandbox), CONFIGURATION);

    // Key exchange a quantum computer cannot read back, and AES-GCM alone
    // (the module's page: cut to atomos).
    assert!(
        written.contains("KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,"),
        "{written}"
    );
    assert!(!written.contains("curve25519-sha256"), "{written}");
    assert!(
        written.contains("Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com\n"),
        "{written}"
    );
    assert!(!written.contains("chacha20"), "{written}");
    assert!(written.contains("MACs hmac-sha2-512-etm@openssh.com"));
    assert!(
        written.contains("HostKeyAlgorithms ssh-ed25519,"),
        "{written}"
    );
    assert!(written.contains("RekeyLimit 1G 1h"), "{written}");
    // As long as the check step lets through, and no longer.
    assert!(
        written.contains(&format!(
            "RequiredRSASize {}",
            atomos_config::schema::SHORTEST_RSA
        )),
        "{written}"
    );
    // Ed25519 on a security key too, and such a key only when it is touched
    // (Q-087); ECDSA on the NIST curves neither way.
    assert!(written.contains("sk-ssh-ed25519@openssh.com,"), "{written}");
    assert!(
        written.contains("PubkeyAuthOptions touch-required"),
        "{written}"
    );
    assert!(!written.contains("ecdsa"), "{written}");
    assert!(!written.contains("hmac-sha1"), "{written}");
    assert!(!written.contains("cbc"), "{written}");
}

#[test]
fn only_the_accounts_the_block_names_may_log_in() {
    // `archivist` is an account with a key on it, which is exactly the situation
    // this is about: a key is not a permission.
    let sandbox = OpensshPackaging::default();
    let written = text(&common::build_on(PROJECT, GRANTED, &sandbox), CONFIGURATION);

    assert!(written.contains("AllowUsers nick"), "{written}");
    assert!(
        !written.contains("archivist"),
        "an account with keys and no grant stays out:\n{written}"
    );
}

// --- what it takes away again ------------------------------------------

#[test]
fn the_host_keys_the_package_made_do_not_ship() {
    // They were made in the build sandbox, so every machine built from this
    // configuration would carry the same ones -- which is the one thing a host
    // key may never be.
    let sandbox = OpensshPackaging::default();
    let image = common::build_on(PROJECT, GRANTED, &sandbox);

    let left: Vec<&String> = image
        .entries()
        .keys()
        .filter(|path| path.starts_with("etc/ssh/ssh_host_"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn this_machine_makes_its_own_host_keys_on_its_first_boot() {
    // The package's own unit does it, so nothing here needs root or a unit of
    // its own. It is `WantedBy=ssh.service`, which is where it is enabled: the
    // keys exist before anything answers with them.
    let sandbox = OpensshPackaging::default();
    let image = common::build_on(PROJECT, GRANTED, &sandbox);

    assert_eq!(
        image
            .entry("/etc/systemd/system/ssh.service.wants/sshd-keygen.service")
            .expect("enabled")
            .content,
        Content::Symlink("/usr/lib/systemd/system/sshd-keygen.service".to_owned())
    );
}

#[test]
fn the_unit_that_makes_the_keys_asks_about_the_keys() {
    // The packaged unit asks ConditionFirstBoot, which is a question about the
    // machine. The question here is about the keys: this image ships none,
    // whatever systemd thinks about how often this machine has started. An
    // image without this drop-in boots with sshd saying "no hostkeys
    // available -- exiting", five times, and that is how it was found.
    let sandbox = OpensshPackaging::default();
    let written = text(
        &common::build_on(PROJECT, GRANTED, &sandbox),
        "/etc/systemd/system/sshd-keygen.service.d/10-atomos.conf",
    );

    // The first boot is not asked: the drop-in replaces the unit's conditions
    // whole, which the unit module's own oracle shows systemd doing.
    assert!(!written.contains("ConditionFirstBoot"), "{written}");
    assert!(
        written.contains("\nConditionPathExists=!/etc/ssh/ssh_host_ed25519_key\n"),
        "{written}"
    );
    // The packaged unit's other two are asked again rather than lost.
    for kept in [
        "\nConditionPathIsReadWrite=/etc/ssh\n",
        "\nConditionPathIsSymbolicLink=!/etc/ssh\n",
    ] {
        assert!(written.contains(kept), "{kept:?} was lost: {written}");
    }
}

#[test]
fn the_program_behind_sftp_is_still_there_because_a_package_shipped_it() {
    // This module used to delete it, which was the only way to turn SFTP off:
    // `Subsystem` may be defined once, and a second definition makes sshd refuse
    // to start. §12a settled it the other way (Q-057) -- nothing a package ships
    // is removed -- so SFTP stays on and the option to turn it off is gone.
    let sandbox = OpensshPackaging::default();
    let image = common::build_on(PROJECT, GRANTED, &sandbox);

    assert!(
        image.exists("/usr/lib/openssh/sftp-server"),
        "a file a package installed is not this project's to delete"
    );
    assert!(
        image.exists("/etc/ssh/sshd_config"),
        "and the distribution's own file is untouched"
    );
}

// --- the port ----------------------------------------------------------

#[test]
fn the_port_is_open_where_the_block_said_and_nowhere_else() {
    // The firewall writes this, not this module -- a ruleset has one writer.
    // It is asserted here because it is the `ssh` block's statement.
    let sandbox = OpensshPackaging::default();
    let rules = text(
        &common::build_on(PROJECT, GRANTED, &sandbox),
        "/etc/nftables.conf",
    );

    assert!(
        rules.contains("iifname \"private\" tcp dport 22 "),
        "{rules}"
    );
    assert!(
        rules.contains("# ssh, which this file asked for"),
        "with the reason beside it:\n{rules}"
    );

    let sandbox = OpensshPackaging::default();
    let closed = text(
        &common::build_on(PROJECT, WITHOUT, &sandbox),
        "/etc/nftables.conf",
    );
    assert!(!closed.contains("dport 22"), "{closed}");
}

// --- what is refused ---------------------------------------------------

/// A machine whose one account gets a key pair from the build.
const GENERATED: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    \
     role: provider\n  - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\nssh:\n  reachable_from: \
     [private]\n  users:\n    - user: nick\n      keys: [generate]\n";

#[test]
fn a_generated_public_key_is_the_one_the_account_gets() {
    // The half the operator keeps never comes near this: what the image gets is
    // the public line, and it gets it from the material the build produced
    // rather than from the configuration, which does not contain it.
    let config = common::on(PROJECT, GENERATED);
    let registry = atomos_modules::registry().expect("it registers");

    let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB+madeUpButWellFormedEnough nick@gw";
    let material = Generated::of([("ssh-nick".to_owned(), line.to_owned())]);
    let plan = plan::derive(&config, &registry, &Auxiliary::generating(material))
        .expect("a plan with a generated key in it");

    let mut image = common::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &OpensshPackaging::default(),
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));

    assert_eq!(
        text(&image, "/home/nick/.ssh/authorized_keys").trim(),
        line,
        "the account is opened with the key this build made and no other"
    );
}

/// The same machine, and root let in too, by the key the build makes it.
fn rooted() -> String {
    GENERATED.replace(
        "      keys: [generate]\n",
        "      keys: [generate]\n    - user: root\n      keys: [generate]\n",
    )
}

#[test]
fn root_logs_in_by_the_key_the_build_made_it_and_only_where_the_block_names_it() {
    // Q-178: by key alone, as `sshd` is told of root by name; its key in its
    // own home, the one every image has.
    let config = common::on(PROJECT, &rooted());
    let registry = atomos_modules::registry().expect("it registers");
    let ours = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB+madeUpButWellFormedEnough nick@gw";
    let roots = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB+madeUpForRootWellFormedToo root@gw";
    let material = Generated::of([
        ("ssh-nick".to_owned(), ours.to_owned()),
        ("ssh-root".to_owned(), roots.to_owned()),
    ]);
    let plan = plan::derive(&config, &registry, &Auxiliary::generating(material))
        .expect("a plan with root's key in it");
    let mut image = common::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &OpensshPackaging::default(),
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let written = text(&image, CONFIGURATION);
    for line in [
        "PermitRootLogin prohibit-password\n",
        "AllowUsers root\n",
        "AuthenticationMethods publickey\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    assert_eq!(text(&image, "/root/.ssh/authorized_keys").trim(), roots);
    let keys = image.entry("/root/.ssh/authorized_keys").expect("there");
    assert_eq!((keys.mode, keys.owner), (0o600, Owner::ROOT));
    // Without root in the block, not at all, and no key on root's account.
    let image = common::build_on(PROJECT, GRANTED, &OpensshPackaging::default());
    assert!(text(&image, CONFIGURATION).contains("PermitRootLogin no\n"));
    assert!(!image.exists("/root/.ssh/authorized_keys"));
}

#[test]
fn root_logs_in_by_a_key_of_the_operator_s_own_or_by_both() {
    // Q-250: a public key written for root, as for anybody, beside the one
    // the build makes it or in its place -- in root's own home, root's alone.
    let own = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB+theOperatorsOwnKeyWellFormed ops@desk";
    let made = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB+madeUpForRootWellFormedToo root@gw";
    let registry = atomos_modules::registry().expect("it registers");
    for (keys, expected) in [
        (format!("[\"{own}\"]"), vec![own]),
        (format!("[\"{own}\", generate]"), vec![own, made]),
    ] {
        let source = rooted().replace(
            "    - user: root\n      keys: [generate]\n",
            &format!("    - user: root\n      keys: {keys}\n"),
        );
        let config = common::on(PROJECT, &source);
        let material = Generated::of([
            (
                "ssh-nick".to_owned(),
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB+madeUpButWellFormedEnough nick@gw"
                    .to_owned(),
            ),
            ("ssh-root".to_owned(), made.to_owned()),
        ]);
        let plan =
            plan::derive(&config, &registry, &Auxiliary::generating(material)).expect("a plan");
        let mut image = common::image();
        run::run(
            &plan,
            &registry,
            &mut image,
            &Sources::new("/nonexistent"),
            &OpensshPackaging::default(),
            &Cache::none(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        assert_eq!(
            text(&image, "/root/.ssh/authorized_keys")
                .lines()
                .collect::<Vec<_>>(),
            expected,
            "{keys}"
        );
        let written = image.entry("/root/.ssh/authorized_keys").expect("there");
        assert_eq!((written.mode, written.owner), (0o600, Owner::ROOT));
        assert!(text(&image, CONFIGURATION).contains("PermitRootLogin prohibit-password\n"));
    }
}

#[test]
fn a_generated_key_changes_the_step_it_is_in() {
    // Why the public half travels through the step rather than being read at
    // run time: two different keys have to be two different cache keys, or the
    // second build serves the first one's `authorized_keys` (§13).
    let config = common::on(PROJECT, GENERATED);
    let registry = atomos_modules::registry().expect("it registers");
    let planned = |line: &str| {
        let material = Generated::of([("ssh-nick".to_owned(), line.to_owned())]);
        plan::derive(&config, &registry, &Auxiliary::generating(material))
            .expect("a plan")
            .result()
    };
    assert_ne!(
        planned("ssh-ed25519 AAAAone nick@gw"),
        planned("ssh-ed25519 AAAAtwo nick@gw")
    );
}

#[test]
fn a_build_that_produced_no_key_for_a_generated_account_says_so() {
    // The account would be created with no key at all, `sshd` would let it in,
    // and nobody could get in with anything: a machine locked against its own
    // operator. It is a defect rather than a configuration error, so it says
    // what is missing and stops (§6a).
    let config = common::on(PROJECT, GENERATED);
    let registry = atomos_modules::registry().expect("it registers");

    let Err(error) = plan::derive(
        &config,
        &registry,
        &Auxiliary::generating(Generated::of([])),
    ) else {
        panic!("an account whose key this build did not make is not something to build");
    };
    assert!(
        atomos_journal::said(&error).contains("nick"),
        "{}",
        atomos_journal::said(&error)
    );
    assert!(
        atomos_journal::said(&error).contains("ssh-nick"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn validating_plans_a_generated_account_without_making_a_key() {
    // `atomos validate` derives a plan and must not leave a private key on
    // somebody's disk, so it plans against no material at all -- which is a
    // different thing from a build that produced none.
    let config = common::on(PROJECT, GENERATED);
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new())
        .expect("a plan can be derived without a key being made");
    assert!(
        plan.steps
            .iter()
            .any(|planned| planned.step.summary == "Create user account: nick")
    );
}

#[test]
fn the_server_is_a_step_of_its_own_and_lets_nobody_in_by_itself() {
    // Who may log in is the other step's, so that changing it does not
    // install the server again (Q-106): the step that installs names nobody,
    // and writes nothing that would let anybody in.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let sandbox = OpensshPackaging::default();
    let mut image = common::image();
    atomos_modules::ssh::Ssh
        .run(
            &Step::new(
                "ssh",
                "install the ssh server",
                atomos_modulekit::limit::Limit::minutes(1),
            ),
            &mut Build {
                image: &mut image,
                sources: &common::nothing_to_read(),
                sandbox: &sandbox,
                written: &atomos_modulekit::written::Written::default(),
            },
        )
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert!(
        image.exists("/etc/systemd/system/multi-user.target.wants/ssh.service"),
        "installed and started"
    );
    assert!(
        !image.exists("/etc/ssh/sshd_config.d/10-atomos.conf"),
        "and nobody let in by the step that installs it"
    );
}

// --- the host key (Q-128) ------------------------------------------------

/// The machine `GRANTED` is, with a pool and a vault that opens at boot: one
/// that keeps its host key, in the vault's runtime half on that pool.
fn keeping() -> String {
    format!(
        "{GRANTED}pools:\n  - name: data\n    disks: 1\n    \
         mirrored: false\n    datasets:\n      - name: home\n        \
         path: /srv/home\n"
    )
}

const MAKES: &str = "/etc/systemd/system/sshd-keygen.service.d/20-atomos-ed25519.conf";
const CONFINED: &str = "/etc/systemd/system/sshd-keygen.service.d/90-atomos-hardening.conf";
const GIVEN_BY: &str = "/etc/systemd/system/ssh.service.d/20-atomos-host-key.conf";
const TABLE: &str = "/etc/atomos/credentials.d/ssh";

/// The `HostKey` lines of what this build wrote for sshd.
fn host_keys(image: &Rootfs) -> Vec<String> {
    text(image, CONFIGURATION)
        .lines()
        .filter(|line| line.starts_with("HostKey "))
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_machine_makes_one_host_key_and_it_is_ed25519() {
    // Debian's unit runs `ssh-keygen -A`, every kind it knows, RSA and ECDSA
    // beside Ed25519. What a machine makes is as strong as it can be, so it
    // makes the one -- and sshd is told it is the one, whether the machine
    // keeps it or not.
    for source in [GRANTED.to_owned(), keeping()] {
        let image = common::build_on(PROJECT, &source, &OpensshPackaging::default());
        let made = text(&image, MAKES);
        assert!(
            made.contains(
                "\nExecStart=\nExecStart=/usr/bin/ssh-keygen -q -t ed25519 -N \"\" \
                 -f /etc/ssh/ssh_host_ed25519_key\n"
            ),
            "the packaged command is replaced, not added to: {made}"
        );
        assert_eq!(
            host_keys(&image).len(),
            1,
            "{}",
            text(&image, CONFIGURATION)
        );
    }
}

#[test]
fn the_unit_that_makes_the_key_runs_under_the_baseline() {
    // Debian's unit runs as root and confines nothing. It makes a key in
    // /etc/ssh and, where the machine keeps it, hands it over a local socket:
    // that, and no capability, under the baseline every unit of atomos's
    // carries -- whether the machine keeps the key or not.
    for source in [GRANTED.to_owned(), keeping()] {
        let image = common::build_on(PROJECT, &source, &OpensshPackaging::default());
        let confined = text(&image, CONFINED);
        for line in [
            "\nProtectSystem=strict\n",
            "\nReadWritePaths=/etc/ssh\n",
            "\nRestrictAddressFamilies=AF_UNIX\n",
            "\nCapabilityBoundingSet=\nCapabilityBoundingSet=\n",
            "\nPrivateDevices=yes\n",
            "\nNoNewPrivileges=yes\n",
        ] {
            assert!(confined.contains(line), "{line:?}: {confined}");
        }
    }
}

#[test]
fn a_machine_that_keeps_nothing_answers_with_the_key_this_boot_made() {
    // No pool: nothing outlives a boot, the host key included (Q-114). The
    // key Debian's unit makes is the one sshd answers with, and nothing hands
    // it anywhere.
    let image = common::build_on(PROJECT, GRANTED, &OpensshPackaging::default());
    assert_eq!(host_keys(&image), ["HostKey /etc/ssh/ssh_host_ed25519_key"]);
    for absent in [GIVEN_BY, TABLE] {
        assert!(!image.exists(absent), "{absent}");
    }
    let made = text(&image, MAKES);
    assert!(!made.contains("atomos-keyring"), "{made}");
    assert!(!made.contains("ExecStartPost"), "{made}");
    // And says so at every boot, where systemd says it has made it (Q-049).
    assert!(
        made.contains(
            "\nDescription=Make this machine's SSH host key, which lasts until it stops\n"
        ),
        "{made}"
    );
    let asked = text(
        &image,
        "/etc/systemd/system/sshd-keygen.service.d/10-atomos.conf",
    );
    assert!(!asked.contains("/run/atomos-keyring/"), "{asked}");
}

#[test]
fn a_machine_with_a_pool_makes_its_key_once_and_hands_it_to_the_vault() {
    // The first boot makes it and hands it to the keyring, which keeps it on the
    // pool and takes it from /etc/ssh; every boot after finds it held and
    // makes none.
    let image = common::build_on(PROJECT, &keeping(), &OpensshPackaging::default());

    let asked = text(
        &image,
        "/etc/systemd/system/sshd-keygen.service.d/10-atomos.conf",
    );
    assert!(
        asked.contains("\nConditionPathExists=!/run/atomos-keyring/kept/ssh_host_ed25519_key\n"),
        "made once, never while the vault holds one: {asked}"
    );
    assert!(
        asked.contains("\nConditionPathExists=!/etc/ssh/ssh_host_ed25519_key\n"),
        "{asked}"
    );
    // Asked only once the keyring has said what it holds.
    let made = text(&image, MAKES);
    assert!(made.contains("\nAfter=atomos-keyring.service\n"), "{made}");
    assert!(
        made.contains("\nDescription=Make this machine's SSH host key, which its vault keeps\n"),
        "{made}"
    );

    // And handed to the keyring by the unit that made it, once made: the keyring
    // keeps it, written to the pool, and takes it from /etc/ssh.
    assert!(
        made.contains(
            "\nExecStartPost=/usr/lib/atomos/atomos-keyring keep ssh_host_ed25519_key \
             /etc/ssh/ssh_host_ed25519_key\n"
        ),
        "{made}"
    );

    // The keyring keeps what the table lets it keep, and from that unit alone.
    let table = image.entry(TABLE).expect("the table");
    assert_eq!(table.mode, 0o600, "names only, and root's alone");
    let lines: Vec<String> = text(&image, TABLE)
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lines,
        [
            "give\tssh.service\tssh_host_ed25519_key\tssh_host_ed25519_key",
            "keep\tsshd-keygen.service\tssh_host_ed25519_key",
        ]
    );
}

#[test]
fn sshd_is_given_the_kept_key_by_systemd_from_the_agent() {
    // Never back into /etc/ssh: systemd asks the keyring for it when sshd
    // starts, into sshd's own credential directory, and sshd is told to read
    // it there. Debian's unit stays as it is -- a drop-in beside it.
    let image = common::build_on(PROJECT, &keeping(), &OpensshPackaging::default());
    assert_eq!(
        host_keys(&image),
        ["HostKey /run/credentials/ssh.service/ssh_host_ed25519_key"]
    );
    let given = text(&image, GIVEN_BY);
    assert!(
        given.contains("\nLoadCredential=ssh_host_ed25519_key:/run/atomos-keyring/give\n"),
        "{given}"
    );
    assert!(
        given.contains("\nAfter=atomos-keyring.service sshd-keygen.service\n"),
        "{given}"
    );
    assert!(
        !image.exists("/etc/systemd/system/ssh.service"),
        "Debian's unit untouched"
    );
}

#[test]
fn a_machine_that_starts_keeping_its_key_builds_its_server_again() {
    // Whether the key is kept is in both steps' inputs: a machine given a
    // pool must not be served the server a machine without one was built
    // with, whose sshd reads its key from /etc/ssh (§13).
    let registry = atomos_modules::registry().expect("it registers");
    let keys = |source: &str| {
        let config = common::on(PROJECT, source);
        plan::derive(&config, &registry, &Auxiliary::new())
            .expect("a plan")
            .steps
            .into_iter()
            .filter(|planned| planned.module == "ssh")
            .map(|planned| planned.key)
            .collect::<Vec<_>>()
    };
    let (without, with) = (keys(GRANTED), keys(&keeping()));
    assert_eq!(without.len(), 2);
    assert_eq!(with.len(), 2);
    for (one, other) in without.iter().zip(&with) {
        assert_ne!(one, other);
    }
}

// --- what sshd itself says (§7) ------------------------------------------

/// sshd's own reading of the file this build writes for it.
///
/// `-t` checks the configuration and starts nothing, as any user; `-T` prints
/// what sshd would then do for a given connection, which is the part a typo in
/// a keyword's *value* would change without `-t` minding. It wants a host key
/// to start from, and one is made for the occasion.
#[test]
#[ignore = "an oracle: needs sshd and ssh-keygen, and the mechanism stage runs it"]
fn sshd_reads_the_file_this_build_writes_for_it() {
    use std::process::Command;

    let temporary = tempfile::Builder::new()
        .prefix("atomos-sshd-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let key = directory.join("host_key");
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .output()
        .expect("ssh-keygen is installed; the mechanism stage checks for it");
    assert!(made.status.success(), "a host key for the occasion");

    // The host key is read where it is, as sshd reads the file: where the
    // machine keeps nothing, and where it keeps it.
    for (source, host_key) in [
        (GRANTED.to_owned(), "/etc/ssh/ssh_host_ed25519_key"),
        (
            keeping(),
            "/run/credentials/ssh.service/ssh_host_ed25519_key",
        ),
    ] {
        let image = common::build_on(PROJECT, &source, &OpensshPackaging::default());
        let file = directory.join("10-atomos.conf");
        std::fs::write(&file, text(&image, CONFIGURATION)).expect("written");

        let sshd = |arguments: &[&str]| {
            Command::new("/usr/sbin/sshd")
                .args(arguments)
                .arg("-f")
                .arg(&file)
                .arg("-h")
                .arg(&key)
                .output()
                .expect("sshd is installed; the mechanism stage checks for it")
        };
        let checked = sshd(&["-t"]);
        assert!(
            checked.status.success(),
            "sshd refused what this build wrote for it:\n{}",
            String::from_utf8_lossy(&checked.stderr)
        );

        let effective = sshd(&["-T", "-C", "user=nick,host=client,addr=192.168.10.20"]);
        let said = String::from_utf8_lossy(&effective.stdout).to_lowercase();
        for line in [
            "allowusers nick",
            "passwordauthentication no",
            "permitrootlogin no",
            // Each line the cut to atomos added, as this OpenSSH reads it.
            &format!("kexalgorithms {}", atomos_config::expectations::SSH_KEX),
            &format!("ciphers {}", atomos_config::expectations::SSH_CIPHERS),
            &format!("macs {}", atomos_config::expectations::SSH_MACS),
            "hostkeyalgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com",
            "disableforwarding yes",
            "gssapiauthentication no",
            "hostbasedauthentication no",
            "ignorerhosts yes",
            "usepam yes",
            "maxstartups 10:30:60",
            "loglevel verbose",
            "requiredrsasize 3072",
            "rekeylimit 1073741824 3600",
            "compression no",
        ] {
            assert!(said.contains(line), "sshd would not do {line:?}:\n{said}");
        }
        // The one the file names, beside the one this test gave it to start.
        let keys: Vec<&str> = said
            .lines()
            .filter_map(|line| line.strip_prefix("hostkey "))
            .filter(|path| !path.ends_with("/host_key"))
            .collect();
        assert_eq!(keys, [host_key], "{said}");
    }
    // Root, where the block lets it in (Q-178): by key alone, as sshd reads
    // the file for root.
    let image = common::build_on(PROJECT, &rooted(), &OpensshPackaging::default());
    let file = directory.join("10-atomos.conf");
    std::fs::write(&file, text(&image, CONFIGURATION)).expect("written");
    let effective = Command::new("/usr/sbin/sshd")
        .args(["-T", "-C", "user=root,host=client,addr=192.168.10.20", "-f"])
        .arg(&file)
        .arg("-h")
        .arg(&key)
        .output()
        .expect("sshd is installed");
    let said = String::from_utf8_lossy(&effective.stdout).to_lowercase();
    for line in [
        "permitrootlogin without-password",
        "allowusers root",
        "authenticationmethods publickey",
    ] {
        assert!(said.contains(line), "sshd would not do {line:?}:\n{said}");
    }
}

/// The most `systemd-analyze security` may score the unit that makes the key
/// at, in tenths, under the drop-ins this build lays over it. Debian's unit
/// alone scores 9.4; with them it scores 1.6: root without a capability,
/// reaching /etc/ssh and a local socket and nothing else. 2.0 leaves the room
/// a systemd update moving a weight needs without letting a lost directive
/// through.
const KEYGEN_EXPOSURE: u32 = 20;

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_unit_that_makes_the_key_under_its_ceiling() {
    let image = common::build_on(PROJECT, &keeping(), &OpensshPackaging::default());
    let analysed = |drop_ins: bool| {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-sshd-keygen-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the call's own");
        let root = temporary.path();
        let units = root.join("usr/lib/systemd/system");
        std::fs::create_dir_all(&units).expect("made");
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/units/sshd-keygen.service"),
            units.join("sshd-keygen.service"),
        )
        .expect("Debian's unit");
        if drop_ins {
            let directory = "/etc/systemd/system/sshd-keygen.service.d";
            std::fs::create_dir_all(root.join(&directory[1..])).expect("made");
            for name in [
                "10-atomos.conf",
                "20-atomos-ed25519.conf",
                "90-atomos-hardening.conf",
            ] {
                let path = format!("{directory}/{name}");
                std::fs::write(root.join(&path[1..]), text(&image, &path)).expect("written");
            }
        }
        let out = std::process::Command::new("systemd-analyze")
            .arg("security")
            .arg("--offline=true")
            .arg(format!("--root={}", root.display()))
            .arg(format!("--threshold={KEYGEN_EXPOSURE}"))
            .arg("sshd-keygen.service")
            .output()
            .expect("systemd-analyze runs");
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        let score = said
            .lines()
            .find(|line| line.contains("Overall exposure level"))
            .unwrap_or_default()
            .to_owned();
        (out.status.success(), score)
    };
    let (bare, bare_score) = analysed(false);
    let (confined, score) = analysed(true);
    assert!(
        !bare,
        "Debian's unit alone is under {KEYGEN_EXPOSURE}, or the ceiling proves nothing: \
         {bare_score}"
    );
    assert!(confined, "over {KEYGEN_EXPOSURE}: {score}");
    eprintln!("sshd-keygen.service: {bare_score} / {score}");
}
