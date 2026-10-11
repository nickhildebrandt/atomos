// SPDX-License-Identifier: Apache-2.0

//! Remote access, off unless it was asked for — and narrow when it was.
//!
//! Most of what this module does is *take away*, which is the half a test has
//! to carry: a package that installed cleanly and left a shared host key
//! behind looks exactly like one that did not.

mod base;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::{Content, Entry};
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Generated, Rootfs, Sources};

/// A sandbox that leaves behind what `openssh-server` leaves behind.
///
/// The two things that matter are what the maintainer script produced — a set
/// of host keys, made here in the sandbox — and the program behind the SFTP
/// subsystem. A test against a sandbox that installed nothing would prove
/// nothing about either.
#[derive(Default)]
struct Packaging {
    asked: Mutex<Vec<String>>,
}

impl Sandbox for Packaging {
    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        let mut asked = self.asked.lock().expect("nothing else holds it");
        let installing_ssh = commands
            .iter()
            .flatten()
            .any(|word| word == "openssh-server");
        for command in commands {
            asked.extend(command.iter().cloned());
        }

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
        image
            .undergo(&[], entries.into_iter().collect())
            .expect("a tree the image can hold");
        Ok(())
    }
}

fn build(source: &str, sandbox: &Packaging) -> Rootfs {
    let config = parse("gw.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        sandbox,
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

/// A machine with two accounts and one way in.
///
/// `archivist` is the point of the second one: an account that exists, is not in
/// the block, and therefore cannot log in. It carries no keys, because
/// declaring keys for an account nothing lets in is itself a contradiction the
/// check step refuses -- which is the same rule seen from the other side.
const GRANTED: &str = "name: gw\nnetworks:\n  - name: private\n    \
                       role: provider\n    vlan: 10\n    address: 192.168.10.1/24\ndns:\n  \
                       upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\n    \
                       ssh_keys:\n      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample nick@x\n  \
                       - name: archivist\n\
                       ssh:\n  reachable_from: [private]\n  users:\n    - name: nick\n      \
                       keys: declared\n";

/// The same machine, without the block -- and so without the keys either.
const WITHOUT: &str = "name: gw\nnetworks:\n  - name: private\n    \
                       role: provider\n    vlan: 20\n    address: 192.168.10.1/24\ndns:\n  \
                       upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\n";

const CONFIGURATION: &str = "/etc/ssh/sshd_config.d/10-atomos.conf";

// --- off unless asked for ----------------------------------------------

#[test]
fn a_machine_that_did_not_ask_for_ssh_does_not_get_it() {
    // Not the package, not the configuration, not the step. An account with
    // keys on it is not a request: access is declared or it does not exist.
    let sandbox = Packaging::default();
    let image = build(WITHOUT, &sandbox);

    assert!(!image.exists(CONFIGURATION));
    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(
        !asked.contains(&"openssh-server".to_owned()),
        "and nothing installed it: {asked:?}"
    );

    let config = parse("gw.yaml", WITHOUT).expect("it parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    assert_eq!(
        plan::steps_of(&plan, "ssh"),
        Vec::<&atomos_engine::Planned>::new()
    );
}

#[test]
fn a_machine_that_did_ask_installs_it_and_starts_it() {
    let sandbox = Packaging::default();
    let image = build(GRANTED, &sandbox);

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

// --- what it says ------------------------------------------------------

#[test]
fn keys_are_the_only_way_in() {
    let sandbox = Packaging::default();
    let written = text(&build(GRANTED, &sandbox), CONFIGURATION);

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
    let sandbox = Packaging::default();
    let written = text(&build(GRANTED, &sandbox), CONFIGURATION);

    for line in [
        "AllowTcpForwarding no",
        "AllowAgentForwarding no",
        "AllowStreamLocalForwarding no",
        "GatewayPorts no",
        "PermitTunnel no",
        "X11Forwarding no",
        "PermitUserEnvironment no",
    ] {
        assert!(written.contains(line), "{line} is missing:\n{written}");
    }
}

#[test]
fn the_algorithms_are_written_out_rather_than_left_to_the_distribution() {
    // "Whatever this build of OpenSSH defaults to" is not something anybody
    // can check, and it is not the same on two distributions.
    let sandbox = Packaging::default();
    let written = text(&build(GRANTED, &sandbox), CONFIGURATION);

    assert!(written.contains("KexAlgorithms sntrup761x25519-sha512@openssh.com"));
    assert!(written.contains("Ciphers chacha20-poly1305@openssh.com"));
    assert!(written.contains("MACs hmac-sha2-512-etm@openssh.com"));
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
    let sandbox = Packaging::default();
    let written = text(&build(GRANTED, &sandbox), CONFIGURATION);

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
    let sandbox = Packaging::default();
    let image = build(GRANTED, &sandbox);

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
    let sandbox = Packaging::default();
    let image = build(GRANTED, &sandbox);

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
    let sandbox = Packaging::default();
    let written = text(
        &build(GRANTED, &sandbox),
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
    let sandbox = Packaging::default();
    let image = build(GRANTED, &sandbox);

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
    let sandbox = Packaging::default();
    let rules = text(&build(GRANTED, &sandbox), "/etc/nftables.conf");

    assert!(
        rules.contains("iifname \"private\" tcp dport 22 accept"),
        "{rules}"
    );
    assert!(
        rules.contains("# ssh, which this file asked for"),
        "with the reason beside it:\n{rules}"
    );

    let sandbox = Packaging::default();
    let closed = text(&build(WITHOUT, &sandbox), "/etc/nftables.conf");
    assert!(!closed.contains("dport 22"), "{closed}");
}

// --- what is refused ---------------------------------------------------

/// A machine whose one account gets a key pair from the build.
const GENERATED: &str = "name: gw\nnetworks:\n  - name: private\n    role: provider\n    \
     vlan: 30\n    address: 192.168.10.1/24\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
     users:\n  - name: nick\nssh:\n  reachable_from: [private]\n  users:\n    \
     - name: nick\n      keys: generate\n";

#[test]
fn a_generated_public_key_is_the_one_the_account_gets() {
    // The half the operator keeps never comes near this: what the image gets is
    // the public line, and it gets it from the material the build produced
    // rather than from the configuration, which does not contain it.
    let config = parse("gw.yaml", GENERATED).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");

    let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB+madeUpButWellFormedEnough nick@gw";
    let material = Generated::of([("ssh-nick".to_owned(), line.to_owned())]);
    let plan = plan::derive(&config, &registry, &Auxiliary::generating(material))
        .expect("a plan with a generated key in it");

    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &Packaging::default(),
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));

    assert_eq!(
        text(&image, "/home/nick/.ssh/authorized_keys").trim(),
        line,
        "the account is opened with the key this build made and no other"
    );
}

#[test]
fn a_generated_key_changes_the_step_it_is_in() {
    // Why the public half travels through the step rather than being read at
    // run time: two different keys have to be two different cache keys, or the
    // second build serves the first one's `authorized_keys` (§13).
    let config = parse("gw.yaml", GENERATED).expect("the fixture parses");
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
    let config = parse("gw.yaml", GENERATED).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");

    let Err(error) = plan::derive(
        &config,
        &registry,
        &Auxiliary::generating(Generated::of([])),
    ) else {
        panic!("an account whose key this build did not make is not something to build");
    };
    assert!(atomos_modulekit::said(&error).contains("nick"), "{error}");
    assert!(
        atomos_modulekit::said(&error).contains("ssh-nick"),
        "{error}"
    );
}

#[test]
fn validating_plans_a_generated_account_without_making_a_key() {
    // `atomos validate` derives a plan and must not leave a private key on
    // somebody's disk, so it plans against no material at all -- which is a
    // different thing from a build that produced none.
    let config = parse("gw.yaml", GENERATED).expect("the fixture parses");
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
    use atomos_modulekit::{Build, Module as _, Step};

    let sandbox = Packaging::default();
    let mut image = base::image();
    atomos_modules::ssh::Ssh
        .run(
            &Step::new("ssh", "install the ssh server"),
            &mut Build {
                image: &mut image,
                sources: &base::nothing_to_read(),
                sandbox: &sandbox,
                written: &atomos_modulekit::Written::default(),
            },
        )
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(
        image.exists("/etc/systemd/system/multi-user.target.wants/ssh.service"),
        "installed and started"
    );
    assert!(
        !image.exists("/etc/ssh/sshd_config.d/10-atomos.conf"),
        "and nobody let in by the step that installs it"
    );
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

    let directory = std::env::temp_dir().join(format!("atomos-sshd-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("a directory for the files");
    let key = directory.join("host_key");
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .output()
        .expect("ssh-keygen is installed; the mechanism stage checks for it");
    assert!(made.status.success(), "a host key for the occasion");

    let image = build(GRANTED, &Packaging::default());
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
    ] {
        assert!(said.contains(line), "sshd would not do {line:?}:\n{said}");
    }
    let _ = std::fs::remove_dir_all(&directory);
}
