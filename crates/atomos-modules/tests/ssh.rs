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
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
use atomos_modulekit::sources::Sources;

use common::files::text;

/// A sandbox that leaves behind what `openssh-server` leaves behind.
///
/// The two things that matter are what the maintainer script produced — a set
/// of host keys, made here in the sandbox — and the program behind the SFTP
/// subsystem. A test against a sandbox that installed nothing would prove
/// nothing about either.
///
/// With `scripts`, what Debian's package and scripts do besides: dpkg
/// records the package and the units it ships, each to be enabled for its
/// target, and its script enables both of them (Q-398).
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

    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        let commands = grant.commands();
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
/// [`PACKAGED_UNITS`] enabled for the target its `[Install]` section names.
fn debians_scripts(image: &Rootfs, entries: &mut BTreeMap<String, Entry>) {
    use std::fmt::Write as _;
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
            Entry::file(
                format!("[Service]\nExecStart=/usr/bin/true\n\n[Install]\nWantedBy={target}\n"),
                0o644,
            ),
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
                       149.112.112.112]\nusers:\n  - name: nick\n    service: false\n  - name: \
                       archivist\n    service: false\nssh:\n  reachable_from: [private]\n  users:\n    - user: \
                       nick\n      keys:\n        - ssh-ed25519 \
                       AAAAC3NzaC1lZDI1NTE5AAAAIExample nick@x\n";

/// The same machine, without the block -- and so without the keys either.
const WITHOUT: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    \
                       role: provider\nusers:\n  - name: nick\n    service: false\n";

/// The project every machine here is of: its domain, the network the
/// machine runs, and the one it goes out by.
const PROJECT: &str = "domain: home.arpa\nnetworks:\n  - name: private\n    range: \
                       192.168.10.0/24\n    vlan: 10\n  - name: wan\n    internet: exposed\n";

const CONFIGURATION: &str = "/etc/ssh/sshd_config";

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
        plan::steps_of(&plan, atomos_modules::ssh::ID),
        Vec::<&atomos_engine::plan::Planned>::new()
    );
}

/// Verifies: REQ-SEC-17. Technique: partition. Oracle: specification.
#[test]
fn a_server_brought_without_the_block_is_closed_and_never_started() {
    // `packages` names openssh-server, and no `ssh` block lets anybody in:
    // the package's own file -- an SFTP subsystem started through the
    // account's shell among it -- is replaced by one that lets nobody in,
    // and the package's units stay disabled.
    let sandbox = OpensshPackaging::default();
    let image = common::build_on(
        PROJECT,
        &format!("{WITHOUT}packages: [openssh-server]\n"),
        &sandbox,
    );
    assert_eq!(
        text(&image, CONFIGURATION),
        "# Written by atomos: OpenSSH's own server, which nothing starts, written whole.\n\
         # Changes here are replaced on the next build; change the configuration instead.\n\
         # No ssh block: this server is never started, and would let nobody in.\n\
         DenyUsers *\n"
    );
    assert!(
        !image.exists("/etc/systemd/system/multi-user.target.wants/ssh.service"),
        "nothing starts it"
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
            .expect("dpkg's database reads")
            .into_iter()
            .map(|notice| {
                assert_eq!(notice.id(), "package-unit-disabled");
                notice.text
            })
            .collect()
    };
    let named = "packages: [openssh-server]\n";
    assert_eq!(noticed(&format!("{GRANTED}{named}")), Vec::<String>::new());
    // Its counterpart: the package alone, no `ssh` block. The `ssh` module
    // decides its units there too -- it closes the server's configuration
    // and leaves them disabled -- and its step says so, and what runs it.
    assert_eq!(noticed(&format!("{WITHOUT}{named}")), Vec::<String>::new());
    let config = common::on(PROJECT, &format!("{WITHOUT}{named}"));
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let said: Vec<String> = plan::steps_of(&plan, atomos_modules::ssh::ID)
        .iter()
        .map(|step| step.step.summary.clone())
        .collect();
    assert_eq!(
        said,
        ["Close OpenSSH's own server, which nothing starts: an `ssh` block runs it"]
    );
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
        // One file of keys, root's, the one `users` writes: never the
        // account's home, and not `authorized_keys2`.
        "AuthorizedKeysFile /etc/atomos/ssh/%u\n",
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

/// Verifies: REQ-SEC-253. Technique: partition. Oracle: specification.
///
/// Each list of algorithms `sshd` is told, as the cryptography register's
/// SSH rows say it, whole and once:
/// written out rather than left to the distribution -- "whatever this build
/// of OpenSSH defaults to" is not something anybody can check, and it is
/// not the same on two distributions.
#[test]
fn the_algorithms_are_the_register_s_written_out() {
    use atomos_cryptography::policy::SSH;
    let sandbox = OpensshPackaging::default();
    let written = text(&common::build_on(PROJECT, GRANTED, &sandbox), CONFIGURATION);
    for (keyword, list) in [
        ("KexAlgorithms", SSH.key_exchange),
        ("Ciphers", SSH.ciphers),
        ("MACs", SSH.macs),
        ("HostKeyAlgorithms", SSH.host_keys),
        ("PubkeyAcceptedAlgorithms", SSH.person_keys),
        ("CASignatureAlgorithms", SSH.authorities),
    ] {
        let line = format!("{keyword} {list}");
        assert_eq!(
            written
                .lines()
                .filter(|said| said.starts_with(&format!("{keyword} ")))
                .collect::<Vec<_>>(),
            [line.as_str()],
            "{written}"
        );
    }
    assert!(written.contains("RekeyLimit 1G 1h"), "{written}");
    // A security key only when it is touched (Q-087).
    assert!(
        written.contains("PubkeyAuthOptions touch-required"),
        "{written}"
    );
}

/// Verifies: REQ-SEC-15. Technique: partition. Oracle: specification.
///
/// Each list of algorithms a key is judged by, as the server and the
/// machine's own client are told it, whole: a person's key, a host key and
/// an authority's signature, Ed25519 each, on a security key or not.
#[test]
fn the_server_and_its_client_offer_ed25519_alone() {
    let sandbox = OpensshPackaging::default();
    let written = text(&common::build_on(PROJECT, GRANTED, &sandbox), CONFIGURATION);
    for line in [
        "PubkeyAcceptedAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,\
         sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com\n",
        "HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com,ssh-ed25519\n",
        "CASignatureAlgorithms ssh-ed25519\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    let image = common::build_config(
        &certified(Some(CERTIFICATE), &[REVOKED]),
        &OpensshPackaging::default(),
    );
    let client = text(&image, "/etc/ssh/ssh_config.d/10-atomos.conf");
    assert!(
        client.ends_with(
            "\n    StrictHostKeyChecking yes\n    HostKeyAlgorithms \
             ssh-ed25519-cert-v01@openssh.com,ssh-ed25519\n    CASignatureAlgorithms \
             ssh-ed25519\n    PubkeyAcceptedAlgorithms ssh-ed25519,\
             ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,\
             sk-ssh-ed25519-cert-v01@openssh.com\n    KexAlgorithms \
             mlkem768x25519-sha256\n    Ciphers aes256-gcm@openssh.com\n    MACs \
             hmac-sha2-512-etm@openssh.com\n"
        ),
        "{client}"
    );
}

/// Verifies: REQ-SEC-253. Technique: partition. Oracle: specification.
///
/// The machine's own client, in its `Host` block of the project's machines,
/// asks for the cryptography register's key exchange, cipher and MAC alone:
/// between atomos's machines the highest key exchange alone
/// (D-20261227-1555-8), each list once, as the register says it.
#[test]
fn the_machine_s_own_client_asks_a_project_s_machine_for_the_register_s_lists() {
    use atomos_cryptography::policy::SSH;
    let image = common::build_config(
        &certified(Some(CERTIFICATE), &[REVOKED]),
        &OpensshPackaging::default(),
    );
    let client = text(&image, "/etc/ssh/ssh_config.d/10-atomos.conf");
    let block = client
        .split_once("\nHost ")
        .map_or_else(|| panic!("no Host block:\n{client}"), |(_, block)| block);
    for (keyword, list) in [
        ("KexAlgorithms", SSH.key_exchange),
        ("Ciphers", SSH.ciphers),
        ("MACs", SSH.macs),
    ] {
        let said: Vec<&str> = block
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix(&format!("{keyword} ")))
            .collect();
        assert_eq!(said, [list], "{keyword} in:\n{client}");
    }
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
    // Whether the one key is where a start makes it, under /run: the
    // packaged unit's other two ask whether /etc/ssh may be written, which
    // a start never writes (STD-STRUCT-27).
    assert!(
        written.contains("\nConditionPathExists=!/run/atomos-ssh-host-key/ssh_host_ed25519_key\n"),
        "{written}"
    );
    assert!(!written.contains("/etc/ssh"), "{written}");
}

/// Verifies: REQ-SEC-16. Technique: partition. Oracle: specification.
#[test]
fn sftp_is_sshd_s_own_for_the_accounts_the_block_names() {
    // Q-057 as amended 2026-12-24: SFTP stays on, `sshd`'s own, which never
    // starts a program through the account's shell as Debian's file had it
    // (`Subsystem sftp /usr/lib/openssh/sftp-server`, run as `<shell> -c`).
    // `sshd_config` is written whole -- the one way to take Debian's line
    // back, as `Subsystem` is defined once -- OpenSSH's own directory
    // included first; the SFTP of the accounts named last, as a `Match`
    // block ends at the file's end. The program the package shipped stays:
    // nothing a package ships is deleted (§12a).
    let sandbox = OpensshPackaging::default();
    let image = common::build_on(PROJECT, GRANTED, &sandbox);
    let written = text(&image, CONFIGURATION);
    assert!(
        written.starts_with(
            "# Written by atomos: ssh.users, and the configuration from master prompt section \
             20, written whole.\n"
        ),
        "{written}"
    );
    assert!(
        written.contains("\nInclude /etc/ssh/sshd_config.d/*.conf\n"),
        "{written}"
    );
    assert!(
        written.ends_with("\nMatch User nick\n    Subsystem sftp internal-sftp\n"),
        "{written}"
    );
    // Refused to every other account, by the main part: a Match block's
    // `Subsystem` where the main part defines none takes sshd down.
    assert!(
        written.contains("\nSubsystem sftp internal-sftp -p none\n"),
        "{written}"
    );
    assert!(
        image.exists("/usr/lib/openssh/sftp-server"),
        "a file a package installed is not this project's to delete"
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
     role: provider\n  - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\n    service: false\nssh:\n  reachable_from: \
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
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    assert_eq!(
        text(&image, "/etc/atomos/ssh/nick").trim(),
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
    // Q-178: by key alone, as `sshd` is told of root by name; its key in
    // root's file for it, as every account's is.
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
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let written = text(&image, CONFIGURATION);
    for line in [
        "PermitRootLogin prohibit-password\n",
        "AllowUsers root\n",
        "AuthenticationMethods publickey\n",
    ] {
        assert!(written.contains(line), "{line:?} in:\n{written}");
    }
    assert_eq!(text(&image, "/etc/atomos/ssh/root").trim(), roots);
    let keys = image.entry("/etc/atomos/ssh/root").expect("there");
    assert_eq!((keys.mode, keys.owner), (0o640, Owner::ROOT));
    // Without root in the block, not at all, and no key on root's account.
    let image = common::build_on(PROJECT, GRANTED, &OpensshPackaging::default());
    assert!(text(&image, CONFIGURATION).contains("PermitRootLogin no\n"));
    assert!(!image.exists("/etc/atomos/ssh/root"));
}

#[test]
fn root_logs_in_by_a_key_of_the_operator_s_own_or_by_both() {
    // Q-250: a public key written for root, as for anybody, beside the one
    // the build makes it or in its place -- in root's file for it.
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
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            text(&image, "/etc/atomos/ssh/root")
                .lines()
                .collect::<Vec<_>>(),
            expected,
            "{keys}"
        );
        let written = image.entry("/etc/atomos/ssh/root").expect("there");
        assert_eq!((written.mode, written.owner), (0o640, Owner::ROOT));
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
        atomos_error::said(&error).contains("nick"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        atomos_error::said(&error).contains("ssh-nick"),
        "{}",
        atomos_error::said(&error)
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
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let sandbox = OpensshPackaging::default();
    let mut image = common::image();
    atomos_modules::ssh::Ssh
        .run(
            // What the plan gives the step of a machine whose vault keeps
            // no host key: the server, and the stack its key is sealed with.
            &atomos_modules::systemd::Failed::Said
                .carry(Step::new(
                    atomos_modules::ssh::ID,
                    "install the ssh server",
                    atomos_modulekit::limit::Limit::minutes(1),
                ))
                .installs(["openssh-server"])
                .installs(atomos_modules::systemd::TPM_STACK.iter().copied()),
            &mut Build {
                image: &mut image,
                sources: &common::nothing_to_read(),
                sandbox: &sandbox,
                written: &atomos_modulekit::written::Written::default(),
            },
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        image.exists("/etc/systemd/system/multi-user.target.wants/ssh.service"),
        "installed and started"
    );
    assert_eq!(
        text(&image, CONFIGURATION),
        "Include /etc/ssh/sshd_config.d/*.conf\n",
        "and nobody let in by the step that installs it: the package's own file"
    );
}

// --- the host key (Q-128) ------------------------------------------------

/// The machine `GRANTED` is, with a pool and a vault that opens at boot: one
/// that keeps its host key, in the device vault on that pool.
fn keeping() -> String {
    format!(
        "{GRANTED}pools:\n  - name: data\n    disks: 1\n    \
         datasets:\n      - name: home\n        \
         path: /srv/home\n"
    )
}

const MAKES: &str = "/etc/systemd/system/sshd-keygen.service.d/20-atomos-ed25519.conf";
const CONFINED: &str = "/etc/systemd/system/sshd-keygen.service.d/90-atomos-hardening.conf";
const NEEDS: &str = "/etc/systemd/system/ssh.service.d/20-atomos-host-key.conf";
const TABLE: &str = "/etc/atomos/credentials.d/ssh";
/// The host key agent's unit, which the build writes.
const AGENT: &str = "/etc/systemd/system/atomos-ssh-host-key-agent.service";
/// Where systemd puts the key the agent is given.
const CREDENTIAL: &str = "/run/credentials/atomos-ssh-host-key-agent.service/ssh_host_ed25519_key";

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
                 -f /run/atomos-ssh-host-key/ssh_host_ed25519_key\n"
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
    // Debian's unit runs as root and confines nothing. It makes a key in a
    // directory of root's alone under /run, which systemd makes it, and,
    // where the machine keeps it, hands it over a local socket: that, and no
    // capability, under the baseline every unit of atomos's carries --
    // whether the machine keeps the key or not -- and nothing of the image's
    // written.
    for source in [GRANTED.to_owned(), keeping()] {
        let image = common::build_on(PROJECT, &source, &OpensshPackaging::default());
        let confined = text(&image, CONFINED);
        for line in [
            "\nProtectSystem=strict\n",
            "\nReadWritePaths=\nDeviceAllow=",
            "\nRuntimeDirectory=atomos-ssh-host-key\nRuntimeDirectoryPreserve=yes\n\
             RuntimeDirectoryMode=0700\n",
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
fn a_machine_whose_vault_keeps_no_key_seals_it_to_its_tpm() {
    // No pool, so no vault keeps the key (Q-114): it is sealed to the TPM and
    // kept on the ESP (decision 0065). Opened under /run before
    // sysinit.target at every boot that finds it sealed, or made there by
    // Debian's unit and sealed once made; the agent is given it from there,
    // and nothing hands it to the keyring.
    let sandbox = OpensshPackaging::default();
    let image = common::build_on(PROJECT, GRANTED, &sandbox);
    assert!(!image.exists(TABLE));
    // With what systemd reaches a TPM through, which Debian's systemd only
    // suggests: without it `systemd-creds` sees no TPM where there is one.
    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    for library in TPM_LIBRARIES {
        assert!(asked.contains(&library.to_owned()), "{library}: {asked:?}");
    }
    let agent = text(&image, AGENT);
    for line in [
        "\nLoadCredential=ssh_host_ed25519_key:/run/atomos-ssh-host-key/ssh_host_ed25519_key\n",
        "\nAfter=sshd-keygen.service atomos-ssh-host-key-seal.service\n",
    ] {
        assert!(agent.contains(line), "{line:?}: {agent}");
    }
    let made = text(&image, MAKES);
    assert!(!made.contains("atomos-keyring"), "{made}");
    assert!(!made.contains("ExecStartPost"), "{made}");
    // And says what keeps it, where systemd says it has made one.
    assert!(
        made.contains("\nDescription=Make this machine's SSH host key, which its TPM keeps\n"),
        "{made}"
    );
    let asked = text(
        &image,
        "/etc/systemd/system/sshd-keygen.service.d/10-atomos.conf",
    );
    assert!(!asked.contains("/run/atomos-keyring/"), "{asked}");
    // Neither Debian's unit nor the sealing in atomos Setup, whose start
    // makes and seals no key (decision 0260): the condition alone keeps
    // them out, as the sealing is shown no `/proc/cmdline` to tell Setup's
    // start by (`ProcSubset=pid`; roadmap M4.276).
    for unit in [&asked, &text(&image, SEAL)] {
        assert!(
            unit.contains("ConditionKernelCommandLine=!systemd.unit=atomos-setup.target\n"),
            "{unit}"
        );
    }

    // Opened before sysinit.target, the moment the image's signed PCR policy
    // opens what is sealed to it, and before Debian's unit asks for a key:
    // under a name of its own, then the key's -- and the half-written one
    // taken away however the unit ended. What it opens is PID 1's copy
    // (the_key_opened_is_the_copy_pid_1_held_to_how_atomos_seals_it).
    let open = text(&image, OPEN);
    for line in [
        "\nDescription=Open this machine's SSH host key, which its TPM keeps\n",
        "\nDefaultDependencies=no\n",
        // After every unit of systemd's that reaches the TPM early: a PCR
        // measured during its policy session fails the session.
        "\nAfter=tpm2.target systemd-tpm2-setup-early.service systemd-tpm2-setup.service \
         systemd-pcrmachine.service systemd-pcrfs-root.service\n",
        "\nBefore=sysinit.target sshd-keygen.service shutdown.target\n",
        "\nConditionPathExists=/run/atomos-init/ssh-host-key.tpm\n",
        // Never in atomos Setup, whose PCRs the seal is not bound to
        // (decision 0260, roadmap M8.29).
        "\nConditionKernelCommandLine=!systemd.unit=atomos-setup.target\n",
        "\nType=oneshot\n",
        "\nRemainAfterExit=yes\n",
        "\nExecStart=/usr/bin/systemd-creds decrypt --name=ssh_host_ed25519_key \
         --tpm2-signature=/run/systemd/tpm2-pcr-signature.json /run/atomos-init/ssh-host-key.tpm \
         /run/atomos-ssh-host-key/ssh_host_ed25519_key.opened\n",
        "\nExecStartPost=/usr/bin/mv -T /run/atomos-ssh-host-key/ssh_host_ed25519_key.opened \
         /run/atomos-ssh-host-key/ssh_host_ed25519_key\n",
        // Then said whether the key is in place: where it is not, that this
        // start offers no SSH and the next step (roadmap M4.281).
        "\nExecStopPost=/usr/bin/rm -f /run/atomos-ssh-host-key/ssh_host_ed25519_key.opened\n\
         ExecStopPost=/usr/lib/atomos/atomos-init host-key-opened\n",
        "\nWantedBy=sysinit.target\n",
    ] {
        assert!(open.contains(line), "{line:?}: {open}");
    }
    assert!(image.exists(&format!(
        "/etc/systemd/system/sysinit.target.wants/{OPEN_UNIT}"
    )));

    let seal = text(&image, SEAL);
    // Both as root, for the key and its sealed copy are root's, with the TPM
    // alone of the devices, no socket and no capability, each said on the
    // console where it fails.
    for unit in [&open, &seal] {
        for line in [
            "\nUser=root\n",
            "\nPrivatePIDs=yes\n",
            "\nDeviceAllow=/dev/tpmrm0 rw\n",
            "\nSupplementaryGroups=tss\n",
            "\nDevicePolicy=closed\n",
            "\nRestrictAddressFamilies=none\n",
            "\nPrivateNetwork=yes\n",
            "\nCapabilityBoundingSet=\n",
            "\nStandardError=journal+console\n",
            "\nTimeoutStartSec=1min\n",
            "\nProtectSystem=strict\n",
        ] {
            assert!(unit.contains(line), "{line:?}: {unit}");
        }
        assert!(!unit.contains("/etc/ssh"), "{unit}");
    }
    // The key's place under /run, root's alone, which systemd makes for the
    // opening and keeps; nothing of the image's written. The sealing writes
    // in it, where it takes the public half away once the key is sealed,
    // and makes only its own sealing's directory, gone with it.
    for line in [
        "\nRuntimeDirectory=atomos-ssh-host-key\n",
        "\nRuntimeDirectoryPreserve=yes\n",
        "\nRuntimeDirectoryMode=0700\n",
    ] {
        assert!(open.contains(line), "{line:?}: {open}");
    }
    // The place each names is the claims': one name for the module and
    // the claims that ask it.
    assert!(
        atomos_config::expectations::SSH_HOST_KEY_MADE.starts_with(&format!(
            "{}/",
            atomos_config::expectations::SSH_HOST_KEY_PLACE
        ))
    );
}

#[test]
fn the_key_opened_is_the_copy_pid_1_held_to_how_atomos_seals_it() {
    // The ESP is not signed, and `systemd-creds` opens a credential however
    // it says it is sealed: PID 1 reads the ESP's key where the unit that
    // seals it writes it, and hands a copy on where the unit that opens it
    // looks -- only where it is sealed as atomos seals it -- and why it
    // refused one where the claim reads it (atomos_init::sealed_key).
    assert_eq!(
        format!(
            "{}/{}",
            atomos_init::esp::RUNNING_AT,
            atomos_init::sealed_key::HOST_KEY.sealed
        ),
        atomos_config::expectations::SSH_HOST_KEY_SEALED
    );
    assert_eq!(
        format!("/{}", atomos_init::sealed_key::HOST_KEY.handed),
        atomos_config::expectations::SSH_HOST_KEY_HANDED
    );
    assert_eq!(
        format!("/{}", atomos_init::sealed_key::HOST_KEY.refused),
        atomos_config::expectations::SSH_HOST_KEY_REFUSED
    );
    assert_eq!(
        format!("/{}", atomos_init::sealed_key::HOST_KEY.to_make),
        atomos_config::expectations::SSH_HOST_KEY_TO_MAKE
    );
    // The PCRs PID 1 holds it to, those the unit seals it to.
    let image = common::build_on(PROJECT, GRANTED, &OpensshPackaging::default());
    let seal = text(&image, SEAL);
    let bound = atomos_init::sealed_key::Pcrs(atomos_init::sealed_key::BOUND);
    let policed = atomos_init::sealed_key::Pcrs(atomos_init::sealed_key::POLICED);
    assert!(
        seal.contains(&format!(
            " --with-key=tpm2-with-public-key \
             --tpm2-public-key=/run/systemd/tpm2-pcr-public-key.pem \
             --tpm2-public-key-pcrs={policed} --tpm2-pcrs={bound} "
        )),
        "{seal}"
    );
}

#[test]
fn a_key_made_at_this_boot_is_sealed_by_atomos_init_in_one_process_and_the_barrier_holds() {
    let image = common::build_on(PROJECT, GRANTED, &OpensshPackaging::default());
    let seal = text(&image, SEAL);
    // Sealed once Debian's unit has made one -- which leaves its public half
    // beside it, and an opened key does not -- to the image's policy key for
    // PCR 11 and to PCR 7 and PCR 12: `atomos-init` asked first whether PCR
    // 12 holds noughts, `systemd-creds` sealing into the unit's own runtime
    // directory, and `atomos-init` putting it on the ESP, in one process,
    // proving the sealing first (atomos_init::sealing). No shell, and no
    // step of the ESP's a command of its own: systemd 257 may count a
    // command done while it still runs, and start the next beside it.
    for line in [
        "\nDescription=Seal this machine's SSH host key to its TPM, which keeps it\n",
        "\nAfter=sshd-keygen.service tpm2.target atomos-ssh-host-key-directory.service\n",
        // Its directory made first, by a unit that writes nothing else.
        "\nRequires=atomos-ssh-host-key-directory.service\n",
        "\nConditionPathExists=/run/atomos-ssh-host-key/ssh_host_ed25519_key.pub\n",
        "\nConditionPathExists=/run/atomos-init/ssh-host-key-to-make\n",
        "\nType=oneshot\n",
        "\nRemainAfterExit=yes\n",
        "\nRuntimeDirectory=atomos-ssh-host-key-seal\n",
        // The key's place, and its own directory of the ESP alone, never the
        // machine ID beside it.
        "\nReadWritePaths=/run/atomos-ssh-host-key /efi/EFI/atomos/ssh\n",
        "\nWantedBy=ssh.service\n",
    ] {
        assert!(seal.contains(line), "{line:?}: {seal}");
    }
    let commands = |directive: &str| -> Vec<String> {
        seal.lines()
            .filter_map(|line| line.strip_prefix(directive))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(
        commands("ExecStartPre="),
        [
            "/usr/lib/atomos/atomos-init sealing-allowed".to_owned(),
            "/usr/bin/systemd-creds encrypt --name=ssh_host_ed25519_key \
             --with-key=tpm2-with-public-key \
             --tpm2-public-key=/run/systemd/tpm2-pcr-public-key.pem --tpm2-public-key-pcrs=11 \
             --tpm2-pcrs=7+12 /run/atomos-ssh-host-key/ssh_host_ed25519_key \
             /run/atomos-ssh-host-key-seal/host.tpm"
                .to_owned(),
        ]
    );
    assert_eq!(
        commands("ExecStart="),
        ["/usr/lib/atomos/atomos-init keep-the-sealed-host-key".to_owned()]
    );
    assert!(commands("ExecStartPost=").is_empty(), "{seal}");
    assert!(!seal.contains("/bin/sh"), "{seal}");
    assert!(!seal.contains("DefaultDependencies=no"), "{seal}");
    assert!(image.exists(&format!(
        "/etc/systemd/system/ssh.service.wants/{SEAL_UNIT}"
    )));
    // Decision 0065's barrier, with the first unit that opens a sealed
    // secret: the measurement that ends the moment holds, or the machine
    // stops, before any network.
    let barrier = text(&image, BARRIER);
    for line in ["\nFailureAction=halt\n", "\nBefore=network-pre.target\n"] {
        assert!(barrier.contains(line), "{line:?}: {barrier}");
    }
    // The sealed key's directory, made where the ESP has none by a unit
    // that runs `mkdir` alone, the one that may write the ESP's atomos
    // directory: the sealing unit writes its own directory and not the
    // machine ID beside it.
    let directory = text(&image, DIRECTORY);
    for line in [
        "\nConditionPathIsDirectory=!/efi/EFI/atomos/ssh\n",
        "\nExecStart=/usr/bin/mkdir /efi/EFI/atomos/ssh\n",
        "\nReadWritePaths=/efi/EFI/atomos\n",
        "\nUser=root\n",
        "\nDevicePolicy=closed\n",
        "\nCapabilityBoundingSet=\n",
        "\nPrivateNetwork=yes\n",
    ] {
        assert!(directory.contains(line), "{line:?}: {directory}");
    }
    assert!(!directory.contains("DeviceAllow="), "{directory}");
}

#[test]
fn the_sealing_unit_s_words_and_places_are_atomos_init_s_and_its_claims_say() {
    // The words, the runtime directory and the places are atomos-init's
    // own: what it is asked, where it looks for what was sealed, where it
    // puts it, and the public half it takes away.
    assert_eq!(
        atomos_init::boot::SEALING_ALLOWED,
        atomos_config::expectations::SSH_HOST_KEY_SEALING_ALLOWED
    );
    assert_eq!(
        atomos_init::boot::KEEP_THE_SEALED_HOST_KEY,
        atomos_config::expectations::SSH_HOST_KEY_KEEP
    );
    assert_eq!(
        atomos_init::boot::HOST_KEY_OPENED,
        atomos_config::expectations::SSH_HOST_KEY_OPENED_SAID
    );
    // The key atomos-init looks for once the opening stopped is the one
    // the opening puts in place.
    assert_eq!(
        atomos_init::sealing::Places::running().key(),
        std::path::Path::new(atomos_config::expectations::SSH_HOST_KEY_MADE)
    );
    assert_eq!(
        atomos_init::sealing::SEALED_NOW,
        atomos_config::expectations::SSH_HOST_KEY_SEALED_NOW
    );
    // What the claims ssh:host_key_sealing_proven and
    // ssh:host_key_handed_kept look for is what atomos-init says where
    // nothing was sealed, and where PID 1 handed the sealed key on.
    let handed = atomos_init::sealing::Failure::Handed(
        atomos_config::expectations::SSH_HOST_KEY_HANDED.into(),
    )
    .to_string();
    assert!(
        handed.starts_with(&format!(
            "PID 1 handed the sealed key on at this start ({})",
            atomos_config::expectations::SSH_HOST_KEY_HANDED
        )),
        "{handed}"
    );
    let said =
        atomos_init::sealing::Failure::NothingSealed(atomos_init::sealing::SEALED_NOW.into())
            .to_string();
    assert!(
        said.starts_with(&format!(
            "the sealing left no credential at {}",
            atomos_config::expectations::SSH_HOST_KEY_SEALED_NOW
        )),
        "{said}"
    );
    assert_eq!(
        atomos_init::boot::IN_THE_ROOT,
        "/usr/lib/atomos/atomos-init"
    );
    assert_eq!(
        atomos_init::sealing::SEALED_NOW,
        format!("/run/{}/host.tpm", atomos_init::sealing::RUNTIME_DIRECTORY)
    );
    assert_eq!(
        format!("{}.service", atomos_init::sealing::RUNTIME_DIRECTORY),
        SEAL_UNIT
    );
    let places = atomos_init::sealing::Places::running();
    assert_eq!(
        places.sealed.display().to_string(),
        atomos_config::expectations::SSH_HOST_KEY_SEALED
    );
    assert_eq!(
        places.public.display().to_string(),
        format!("{}.pub", atomos_config::expectations::SSH_HOST_KEY_MADE)
    );
    // The record beside the sealed key, in its directory: written by the
    // one unit that writes there.
    assert_eq!(
        places
            .record
            .parent()
            .map(|directory| directory.display().to_string()),
        Some(atomos_config::expectations::SSH_HOST_KEY_DIRECTORY.to_owned())
    );
    // The program its units run, where the build lays it
    // (atomos-engine's `init_written`).
    assert_eq!(atomos_init::boot::IN_THE_ROOT, atomos_programs::INIT.path);
}

/// Whether systemd would start the unit whose conditions `unit` says --
/// each `ConditionPathExists=` of it, `!` for a path that is not there --
/// on a machine where `present` are the paths there: every condition met,
/// as systemd ANDs the conditions that are not triggering ones.
fn starts_where(unit: &str, present: &[&str]) -> bool {
    unit.lines()
        .filter_map(|line| line.strip_prefix("ConditionPathExists="))
        // An empty one resets those before it, as a drop-in begins.
        .filter(|path| !path.is_empty())
        .all(|path| match path.strip_prefix('!') {
            Some(absent) => !present.contains(&absent),
            None => present.contains(&path),
        })
}

/// `unit` without the line `line`: a breaker's unit.
fn without_the_line(unit: &str, line: &str) -> String {
    unit.lines()
        .filter(|kept| *kept != line)
        .fold(String::new(), |mut without, kept| {
            without.push_str(kept);
            without.push('\n');
            without
        })
}

#[test]
fn a_machine_whose_esp_keeps_a_sealed_key_never_makes_or_seals_a_new_one() {
    // Debian's unit makes no key, and the sealing unit seals none, unless
    // PID 1 found no sealed key on the ESP at all and said so (roadmap
    // M4.278, M4.276; the study earlydone, row D5). A key handed on may not
    // open -- another TPM -- or systemd 257 may count its opening done while
    // it still opens; a key PID 1 refused may be damaged: either way the
    // machine's key is the sealed one, and that start offers no SSH rather
    // than another identity. What PID 1 laid before systemd started
    // decides, and no unit's state; where it laid nothing, nothing is made.
    // Technique: state partition over what PID 1 leaves. Oracle: the
    // owner's rule, detect and warn, never self-repair (D-20261223-0423-2).
    let image = common::build_on(PROJECT, GRANTED, &OpensshPackaging::default());
    let seal = text(&image, SEAL);
    let keygen = text(
        &image,
        "/etc/systemd/system/sshd-keygen.service.d/10-atomos.conf",
    );
    let none = atomos_config::expectations::SSH_HOST_KEY_TO_MAKE;
    assert_eq!(
        format!("/{}", atomos_init::sealed_key::HOST_KEY.to_make),
        none
    );
    let condition = format!("ConditionPathExists={none}");
    for unit in [&keygen, &seal] {
        assert!(unit.contains(&format!("\n{condition}\n")), "{unit}");
    }
    let made = format!("{}.pub", atomos_config::expectations::SSH_HOST_KEY_MADE);
    let made = made.as_str();
    let handed = atomos_config::expectations::SSH_HOST_KEY_HANDED;
    let refused = atomos_config::expectations::SSH_HOST_KEY_REFUSED;
    // A first start: no sealed key on the ESP, a key made, then sealed.
    assert!(starts_where(&keygen, &[none]));
    assert!(starts_where(&seal, &[none, made]));
    // Handed on, whether it opened or not; refused; or nothing said by
    // PID 1: nothing made, nothing sealed.
    for left in [&[handed][..], &[refused], &[]] {
        assert!(!starts_where(&keygen, left), "{left:?}");
        let mut with_a_key = left.to_vec();
        with_a_key.push(made);
        // A key put in /etc/ssh by anything else is still not sealed.
        assert!(!starts_where(&seal, &with_a_key), "{left:?}");
    }
    // The breakers: each condition taken away -- a key made where the
    // sealed one did not open or was refused, and sealed in its place.
    for left in [handed, refused] {
        assert!(starts_where(
            &without_the_line(&keygen, &condition),
            &[left]
        ));
        assert!(starts_where(
            &without_the_line(&seal, &condition),
            &[left, made]
        ));
    }
}

#[test]
fn a_key_made_at_a_start_is_served_only_once_it_is_sealed() {
    // The host key agent, which serves the key to sshd, starts after the
    // sealing unit and needs it, where the TPM keeps the key: a start cut
    // while it seals served no key, so no identity a client saw is lost
    // with it, and a start whose sealing is refused serves none (roadmap
    // M4.276). Where the vault keeps the key, no sealing is asked.
    // Technique: decision table over the two ways a key is kept. Oracle:
    // the brief's order, made, sealed, served.
    let image = common::build_on(PROJECT, GRANTED, &OpensshPackaging::default());
    let agent = text(&image, AGENT);
    for line in [
        format!("\nRequires={SEAL_UNIT}\n"),
        format!("\nAfter=sshd-keygen.service {SEAL_UNIT}\n"),
    ] {
        assert!(agent.contains(&line), "{line}: {agent}");
    }
    let kept = common::build_on(PROJECT, &keeping(), &OpensshPackaging::default());
    let agent = text(&kept, AGENT);
    assert!(!agent.contains(SEAL_UNIT), "{agent}");
    assert!(
        agent.contains("\nAfter=sshd-keygen.service atomos-device-vault-kept.service\n"),
        "{agent}"
    );
}

/// What systemd and the keyring open to reach a TPM: given to a machine
/// that seals its host key to one, and with the keyring to every vault.
const TPM_LIBRARIES: [&str; 4] = [
    "libtss2-esys-3.0.2-0t64",
    "libtss2-rc0t64",
    "libtss2-mu-4.0.1-0t64",
    "libtss2-tcti-device0t64",
];

/// The drop-in that holds decision 0065's barrier.
const BARRIER: &str = "/etc/systemd/system/systemd-pcrphase-sysinit.service.d/10-atomos.conf";

/// The unit that opens the host key the TPM keeps.
const OPEN_UNIT: &str = "atomos-ssh-host-key-open.service";
/// The unit that seals a host key made at this boot to the TPM.
const SEAL_UNIT: &str = "atomos-ssh-host-key-seal.service";
/// [`OPEN_UNIT`]'s file.
const OPEN: &str = "/etc/systemd/system/atomos-ssh-host-key-open.service";
/// [`SEAL_UNIT`]'s file.
const SEAL: &str = "/etc/systemd/system/atomos-ssh-host-key-seal.service";
/// The file of the unit that makes the sealed key's directory.
const DIRECTORY: &str = "/etc/systemd/system/atomos-ssh-host-key-directory.service";

#[test]
fn a_machine_with_a_pool_makes_its_key_once_and_hands_it_to_the_vault() {
    // The first boot makes it and hands it to the keyring, which keeps it on the
    // pool and takes it from where it was made; every boot after finds it
    // held and
    // makes none.
    let sandbox = OpensshPackaging::default();
    let image = common::build_on(PROJECT, &keeping(), &sandbox);
    // The TPM's libraries are there for the keyring, which links them in
    // every image whatever opens its vault (decision 0074 as amended
    // 2026-12-23); nothing seals the key with them (below), and no barrier
    // is laid, since no secret is opened before it.
    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    for library in TPM_LIBRARIES {
        assert!(asked.contains(&library.to_owned()), "{library}: {asked:?}");
    }
    assert!(!image.exists(BARRIER), "nothing opens a sealed secret");

    let asked = text(
        &image,
        "/etc/systemd/system/sshd-keygen.service.d/10-atomos.conf",
    );
    assert!(
        asked.contains("\nConditionPathExists=!/run/atomos-keyring/kept/ssh_host_ed25519_key\n"),
        "made once, never while the vault holds one: {asked}"
    );
    assert!(
        asked.contains("\nConditionPathExists=!/run/atomos-ssh-host-key/ssh_host_ed25519_key\n"),
        "{asked}"
    );
    // Asked only once the vault opened and the keyring has said what it
    // holds: on a start whose vault did not open, nothing is made that it
    // could not keep (Q-499).
    let made = text(&image, MAKES);
    assert!(
        made.contains(
            "\nRequires=atomos-vault-opened.service\nAfter=atomos-vault-opened.service\nConditionPathExists=/run/atomos-keyring/give\n"
        ),
        "{made}"
    );
    assert!(
        made.contains("\nDescription=Make this machine's SSH host key, which its vault keeps\n"),
        "{made}"
    );

    // And handed to the keyring by the unit that made it, once made: the keyring
    // keeps it, written to the pool, and takes it from where it was made.
    assert!(
        made.contains(
            "\nExecStartPost=/usr/lib/atomos/atomos-keyring keep ssh_host_ed25519_key \
             /run/atomos-ssh-host-key/ssh_host_ed25519_key\n"
        ),
        "{made}"
    );

    // Nothing of it sealed to the TPM: the vault keeps it. The sealing
    // unit's place is the one PID 1 asks before it says a sealed key gone
    // (roadmap M4.276), so such an image says none.
    assert!(!image.exists(OPEN) && !image.exists(SEAL));
    assert_eq!(SEAL, format!("/{}", atomos_init::sealing::SEALING_UNIT));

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
            "give\tatomos-ssh-host-key-agent.service\tssh_host_ed25519_key\tssh_host_ed25519_key",
            "keep\tsshd-keygen.service\tssh_host_ed25519_key",
        ]
    );
    // Given to the agent by the keyring, once the vault is open -- it
    // does not start without it (Q-499) -- and the unit that makes the key
    // has run, and only where the device vault that keeps it is open at
    // this start (D-20261225-0413-3).
    let agent = text(&image, AGENT);
    for line in [
        "\nLoadCredential=ssh_host_ed25519_key:/run/atomos-keyring/give\n",
        "\nRequires=atomos-device-vault-kept.service\nAfter=sshd-keygen.service atomos-device-vault-kept.service\n",
        "\nConditionPathIsDirectory=/run/atomos-keyring/kept\n",
        "\nRequires=atomos-vault-opened.service\nAfter=atomos-vault-opened.service\nConditionPathExists=/run/atomos-keyring/give\n",
    ] {
        assert!(agent.contains(line), "{line:?}: {agent}");
    }
}

/// Verifies: D-20261225-0413-3. Technique: decision table over a machine
/// whose device vault keeps the host key and one that seals it to its TPM.
/// Oracle: systemd.unit(5) -- a unit whose condition fails is skipped, which
/// fails nothing that requires it, as `boot-complete.target` requires the
/// server -- and decision 0033 as amended 2026-12-27: where the device vault
/// keeps the key, the unit that makes it, the agent and the server each
/// start only where the keyring holds the device vault open, the agent and
/// the maker after its gate, and none of it on a machine without one.
#[test]
fn the_server_its_agent_and_its_maker_start_only_where_the_device_vault_is_open() {
    let open = "ConditionPathIsDirectory=/run/atomos-keyring/kept";
    let gate = "atomos-device-vault-kept.service";
    let kept = common::build_on(PROJECT, &keeping(), &OpensshPackaging::default());
    let made = text(&kept, MAKES);
    for line in [
        format!("Requires={gate}"),
        format!("After={gate}"),
        open.to_owned(),
    ] {
        assert!(made.lines().any(|held| held == line), "{line}: {made}");
    }
    let agent = text(&kept, AGENT);
    assert!(agent.lines().any(|line| line == open), "{agent}");
    assert!(
        agent
            .lines()
            .any(|line| line.starts_with("Requires=") && line.contains(gate)),
        "{agent}"
    );
    let server = text(&kept, "/etc/systemd/system/ssh.service.d/10-atomos.conf");
    for line in [
        "ConditionPathExists=",
        "ConditionPathExists=!/etc/ssh/sshd_not_to_be_run",
        open,
    ] {
        assert!(server.lines().any(|held| held == line), "{line}: {server}");
    }
    // Sealed to its TPM, no pool: the key is no device vault's.
    let sealed = common::build_on(PROJECT, GRANTED, &OpensshPackaging::default());
    assert!(!sealed.exists("/etc/systemd/system/ssh.service.d/10-atomos.conf"));
    assert!(!text(&sealed, AGENT).contains(open));
    assert!(!text(&sealed, AGENT).contains(gate));
}

#[test]
fn sshd_is_given_no_key_and_signs_through_the_agent_that_holds_it() {
    // On every machine, kept or not: sshd is told the public half and where
    // the agent answers, needs the agent and starts after it -- a drop-in
    // beside Debian's unit, which stays as it is -- and is given no
    // credential at all.
    for source in [GRANTED.to_owned(), keeping()] {
        let image = common::build_on(PROJECT, &source, &OpensshPackaging::default());
        let configured = text(&image, CONFIGURATION);
        assert_eq!(
            host_keys(&image),
            ["HostKey /run/atomos-ssh-host-key-agent/ssh_host_ed25519_key"],
            "{configured}"
        );
        assert!(
            configured.contains("\nHostKeyAgent /run/atomos-ssh-host-key-agent/socket\n"),
            "{configured}"
        );
        let needs = text(&image, NEEDS);
        for line in [
            "\nRequires=atomos-ssh-host-key-agent.service\n",
            "\nAfter=atomos-ssh-host-key-agent.service\n",
        ] {
            assert!(needs.contains(line), "{line:?}: {needs}");
        }
        assert!(!needs.contains("LoadCredential"), "{needs}");
        assert!(!needs.contains("[Service]"), "{needs}");
        assert!(
            !image.exists("/etc/systemd/system/ssh.service"),
            "Debian's unit untouched"
        );
    }
}

#[test]
fn the_agent_holds_the_key_as_a_user_of_the_moment_reaching_nothing_but_its_socket() {
    // An ssh-agent of its own: it is up once the program systemd started has
    // forked, which it does once its socket is bound; then the key is added
    // to it and its public half written where sshd is told. Nothing outlasts
    // it, it loads no library for anyone, and it reaches no network, no
    // device and no capability.
    for source in [GRANTED.to_owned(), keeping()] {
        let image = common::build_on(PROJECT, &source, &OpensshPackaging::default());
        let agent = text(&image, AGENT);
        for line in [
            "\nDescription=Hold this machine's SSH host key, which sshd signs with and never holds\n",
            "\nBefore=ssh.service\n",
            "\nType=forking\n",
            "\nExecStart=/usr/bin/ssh-agent -P \"\" -a /run/atomos-ssh-host-key-agent/socket\n",
            "\nRestart=always\n",
            "\nSuccessExitStatus=2\n",
            "\nDynamicUser=yes\n",
            "\nEnvironment=SSH_AUTH_SOCK=/run/atomos-ssh-host-key-agent/socket\n",
            "\nRuntimeDirectory=atomos-ssh-host-key-agent\n",
            "\nMemoryMax=64M\n",
            "\nTasksMax=8\n",
            // A connection held open for each of sshd's, past systemd's
            // 1024; and the key never swapped out to a device root reads.
            "\nLimitNOFILE=65536\n",
            "\nMemorySwapMax=0\n",
            "\nMemoryZSwapMax=0\n",
            "\nPrivateNetwork=yes\n",
            "\nRestrictAddressFamilies=AF_UNIX\n",
            "\nCapabilityBoundingSet=\n",
            "\nPrivateDevices=yes\n",
            "\nNoNewPrivileges=yes\n",
            "\nProtectSystem=strict\n",
            "\nMemoryDenyWriteExecute=yes\n",
        ] {
            assert!(agent.contains(line), "{line:?}: {agent}");
        }
        // The key added, and then its public half written beside the name.
        let added = agent
            .find(&format!(
                "\nExecStartPost=/usr/bin/ssh-add -q {CREDENTIAL}\n"
            ))
            .unwrap_or_else(|| panic!("no key added: {agent}"));
        let written = agent
            .find(&format!(
                "\nExecStartPost=/bin/sh -c \"exec /usr/bin/ssh-keygen -y -f {CREDENTIAL} > \
                 /run/atomos-ssh-host-key-agent/ssh_host_ed25519_key.pub\"\n"
            ))
            .unwrap_or_else(|| panic!("no public half written: {agent}"));
        assert!(added < written, "{agent}");
        // Pulled in by sshd alone, and writing nothing beside its directory.
        for absent in [
            "[Install]",
            "ReadWritePaths",
            "AmbientCapabilities",
            "DeviceAllow",
        ] {
            assert!(!agent.contains(absent), "{absent}: {agent}");
        }
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn no_unit_given_the_host_key_is_root_able_to_ask_the_keyring_for_it_again() {
    // §12b's eighth rule, as the build's audit of the finished image asks it
    // -- of the units as systemd loads them, Debian's packaged ssh.service
    // among them, with every drop-in over it. The key is the agent's, a user
    // of the moment, and sshd, which is root and may open AF_UNIX, is given
    // none: the image is fit to ship, with a pool and without.
    for source in [GRANTED.to_owned(), keeping()] {
        let mut image = common::build_on(
            PROJECT,
            &source,
            &OpensshPackaging {
                scripts: true,
                ..OpensshPackaging::default()
            },
        );
        assert!(
            image.exists("/usr/lib/systemd/system/ssh.service"),
            "Debian's unit is there to be asked"
        );
        atomos_engine::audit::who_the_services_run_as(&image)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Its counterpart: sshd given the key by the keyring, as it was
        // before the agent, is what the audit refuses.
        image
            .undergo(
                &[],
                vec![(
                    "etc/systemd/system/ssh.service.d/20-atomos-host-key.conf".to_owned(),
                    atomos_modulekit::rootfs::Entry::file(
                        "[Service]\nLoadCredential=ssh_host_ed25519_key:/run/atomos-keyring/give\n",
                        0o644,
                    ),
                )],
            )
            .expect("laid as a package lays it");
        assert!(matches!(
            atomos_engine::audit::who_the_services_run_as(&image),
            Err(atomos_engine::audit::Carries::RootAsksTheKeyring { .. })
        ));
    }
}

#[test]
fn a_machine_that_starts_keeping_its_key_builds_its_server_again() {
    // Whether the key is kept is in the server step's inputs: a machine
    // given a pool must not be served the server a machine without one was
    // built with, whose agent reads its key from /run (§13).
    let registry = atomos_modules::registry().expect("it registers");
    let keys = |source: &str| {
        let config = common::on(PROJECT, source);
        plan::derive(&config, &registry, &Auxiliary::new())
            .expect("a plan")
            .steps
            .into_iter()
            .filter(|planned| planned.module == atomos_modules::ssh::ID)
            .map(|planned| planned.key)
            .collect::<Vec<_>>()
    };
    let (without, with) = (keys(GRANTED), keys(&keeping()));
    assert_eq!(without.len(), 2);
    assert_eq!(with.len(), 2);
    // The server's step, which writes where the agent's key comes from, is
    // another -- and so is every step built on it.
    for (one, other) in without.iter().zip(&with) {
        assert_ne!(one, other);
    }
}

// --- what sshd itself says (§7) ------------------------------------------

/// The configuration this build writes, `configuration`, its include of
/// OpenSSH's own directory moved into `directory`: never the directory of
/// the machine the test runs on, whose files are not the image's.
fn included_from(configuration: &str, directory: &std::path::Path) -> String {
    configuration.replace(
        "Include /etc/ssh/sshd_config.d/*.conf",
        &format!("Include {}/sshd_config.d/*.conf", directory.display()),
    )
}

/// What `sshd` reads the files of this build with: a directory of the
/// test's own, and a host key made in it for the occasion, which `sshd`
/// wants to start from.
struct Reader {
    directory: tempfile::TempDir,
    key: std::path::PathBuf,
}

impl Reader {
    fn new() -> Self {
        let directory = tempfile::Builder::new()
            .prefix("atomos-sshd-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let key = directory.path().join("host_key");
        let made = atomos_testkit::run::pinned("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .output()
            .expect("unshare runs");
        assert!(made.status.success(), "a host key for the occasion");
        Self { directory, key }
    }

    /// `sshd`, given `arguments`, reading `configuration`, its include
    /// moved into the test's directory.
    fn read(&self, configuration: &str, arguments: &[&str]) -> std::process::Output {
        let file = self.directory.path().join("sshd_config");
        std::fs::write(&file, included_from(configuration, self.directory.path()))
            .expect("written");
        atomos_testkit::run::pinned("/usr/sbin/sshd")
            .args(arguments)
            .arg("-f")
            .arg(&file)
            .arg("-h")
            .arg(&self.key)
            .output()
            .expect("unshare runs")
    }

    /// `sshd -T`'s reading for a connection by `user`, lowercase: what it
    /// would do for that account.
    fn read_for(&self, configuration: &str, user: &str) -> String {
        let effective = self.read(
            configuration,
            &[
                "-T",
                "-C",
                &format!("user={user},host=client,addr=192.168.10.20"),
            ],
        );
        assert!(effective.status.success(), "{effective:?}");
        String::from_utf8_lossy(&effective.stdout).to_lowercase()
    }
}

/// Verifies: STD-SEC-57, REQ-SEC-253, REQ-LOGIN-97. Technique: differential.
/// Oracle: reference.
///
/// sshd's own reading of the file this build writes for it: the `sshd` an
/// image installs, Debian's, pinned and laid over the machine's own in a
/// namespace of the test's own (decision 0077).
///
/// `-t` checks the configuration and starts nothing, as any user; `-T` prints
/// what sshd would then do for a given connection, which is the part a typo in
/// a keyword's *value* would change without `-t` minding.
#[test]
#[ignore = "an oracle: needs the pinned /usr/sbin/sshd and ssh-keygen, and the mechanism stage runs it"]
fn sshd_reads_the_file_this_build_writes_for_it() {
    let reader = Reader::new();
    // The host key named and the agent that holds it, as sshd reads the
    // file: where the machine keeps nothing, and where it keeps it. The agent
    // is not there to answer, which sshd says and goes on.
    for source in [GRANTED.to_owned(), keeping()] {
        let image = common::build_on(PROJECT, &source, &OpensshPackaging::default());
        let checked = reader.read(&text(&image, CONFIGURATION), &["-t"]);
        assert!(
            checked.status.success(),
            "sshd refused what this build wrote for it:\n{}",
            String::from_utf8_lossy(&checked.stderr)
        );
        let said = reader.read_for(&text(&image, CONFIGURATION), "nick");
        for line in [
            "allowusers nick",
            "permitrootlogin no",
            "hostkeyagent /run/atomos-ssh-host-key-agent/socket",
        ] {
            assert!(said.contains(line), "sshd would not do {line:?}:\n{said}");
        }
        // Verifies: STD-SEC-57
        // Class: P.
        // Every line of the policy as the policy says sshd reports it, the
        // line `ssh:policy` holds the running server to -- its main part,
        // as the claim asks it, no connection given (oracle: Debian's own
        // sshd reading the file this build wrote).
        let main = reader.read(&text(&image, CONFIGURATION), &["-T"]);
        assert!(main.status.success(), "{main:?}");
        let read = String::from_utf8_lossy(&main.stdout);
        for directive in atomos_config::expectations::SSH_POLICY {
            let reported = directive.reported();
            assert!(
                read.lines().any(|line| line == reported),
                "sshd does not report {reported:?} of {} {}:\n{read}",
                directive.keyword,
                directive.value
            );
        }
        // The cryptography register's lists, each whole as sshd reads it
        // (oracle: the register's SSH rows, Debian's own sshd reading the
        // file this build wrote).
        let ssh = atomos_cryptography::policy::SSH;
        for (keyword, list) in [
            ("kexalgorithms", ssh.key_exchange),
            ("ciphers", ssh.ciphers),
            ("macs", ssh.macs),
            ("hostkeyalgorithms", ssh.host_keys),
            ("pubkeyacceptedalgorithms", ssh.person_keys),
            ("casignaturealgorithms", ssh.authorities),
        ] {
            let line = format!("{keyword} {list}");
            assert!(
                read.lines().any(|said| said == line),
                "sshd does not read {line:?}:\n{read}"
            );
        }
        // The one the file names, beside the one this test gave it to start.
        let keys: Vec<&str> = said
            .lines()
            .filter_map(|line| line.strip_prefix("hostkey "))
            .filter(|path| !path.ends_with("/host_key"))
            .collect();
        assert_eq!(
            keys,
            ["/run/atomos-ssh-host-key-agent/ssh_host_ed25519_key"],
            "{said}"
        );
    }
    // Root, where the block lets it in (Q-178): by key alone, as sshd reads
    // the file for root.
    let image = common::build_on(PROJECT, &rooted(), &OpensshPackaging::default());
    let said = reader.read_for(&text(&image, CONFIGURATION), "root");
    for line in [
        "permitrootlogin without-password",
        "allowusers root",
        "authenticationmethods publickey",
    ] {
        assert!(said.contains(line), "sshd would not do {line:?}:\n{said}");
    }
    // What the breaker of `ssh:allowed/<account>` and
    // `ssh:security_key/<account>` leaves of the file: sshd still reads it,
    // and neither line those claims ask is in its reading.
    let image = common::build_on(PROJECT, GRANTED, &OpensshPackaging::default());
    let left: String = text(&image, CONFIGURATION)
        .lines()
        .filter(|line| {
            atomos_config::expectations::SSH_KEPT_WHEN_SET_ASIDE
                .iter()
                .any(|keyword| line.starts_with(&format!("{keyword} ")))
        })
        .flat_map(|line| [line, "\n"])
        .collect();
    assert_eq!(left.lines().count(), 3, "{left}");
    let said = reader.read_for(&left, "nick");
    assert!(
        !said
            .lines()
            .any(|line| line == "allowusers nick" || line == "pubkeyauthoptions touch-required"),
        "{said}"
    );
}

/// Verifies: REQ-SEC-253. Technique: differential. Oracle: specification
/// (the cryptography register's SSH rows), read against the image's own
/// OpenSSH.
///
/// The register's SSH lists are those of the OpenSSH the image ships --
/// Debian's, pinned (decision 0077) -- by its own word: `ssh -V` names the
/// release the register says it read, every name of every list is one
/// `ssh -Q` knows, and the key exchange is the highest of the standard's
/// that `ssh -Q kex` lists (D-20261227-1555-8): the one the register takes
/// next once the image's OpenSSH offers it, and below it the one it takes
/// now.
#[test]
#[ignore = "an oracle: needs the pinned ssh, and the mechanism stage runs it"]
fn the_register_s_ssh_lists_are_the_highest_the_image_s_openssh_offers() {
    let ssh = atomos_cryptography::policy::SSH;
    let asked = |arguments: &[&str]| -> String {
        let read = atomos_testkit::run::pinned("ssh")
            .args(arguments)
            .output()
            .expect("unshare runs");
        assert!(read.status.success(), "ssh {arguments:?}: {read:?}");
        // `ssh -V` says its release on its error output, `ssh -Q` its
        // lists on its standard output.
        format!(
            "{}{}",
            String::from_utf8_lossy(&read.stdout),
            String::from_utf8_lossy(&read.stderr)
        )
    };
    let release = asked(&["-V"]);
    assert!(
        release.starts_with(&ssh.openssh.replace(' ', "_")),
        "the image's OpenSSH is {release:?}, the register read {}",
        ssh.openssh
    );
    for (query, lists) in [
        ("kex", vec![ssh.key_exchange]),
        ("cipher", vec![ssh.ciphers]),
        ("mac", vec![ssh.macs]),
        (
            "key-sig",
            vec![ssh.key, ssh.host_keys, ssh.person_keys, ssh.authorities],
        ),
    ] {
        let known = asked(&["-Q", query]);
        for name in lists.iter().flat_map(|list| list.split(',')) {
            assert!(
                known.lines().any(|line| line == name),
                "ssh -Q {query} does not list {name}:\n{known}"
            );
        }
    }
    let offered = asked(&["-Q", "kex"]);
    let highest = [ssh.next, ssh.key_exchange]
        .into_iter()
        .find(|exchange| offered.lines().any(|line| line == *exchange));
    assert_eq!(
        highest,
        Some(ssh.key_exchange),
        "the highest key exchange of the standard's the image's OpenSSH offers:\n{offered}"
    );
}

/// Verifies: REQ-SEC-253. Technique: differential. Oracle: specification
/// (the cryptography register's SSH rows), read by the image's own OpenSSH.
///
/// The machine's own client, as the image's OpenSSH -- Debian's, pinned
/// (decision 0077) -- reads the file this build writes for it: for a name
/// of the project's, `ssh -G` reads the register's key exchange, cipher and
/// MAC, each whole; and a server of that name that offers a classical key
/// exchange alone, `curve25519-sha256`, is refused before any key is asked
/// for, in OpenSSH's own words, by what that file says alone.
#[test]
#[ignore = "an oracle: needs the pinned ssh, /usr/sbin/sshd and ssh-keygen, and the mechanism stage runs it"]
fn the_image_s_openssh_reads_the_machine_s_client_block_and_refuses_a_classical_server() {
    let ssh = atomos_cryptography::policy::SSH;
    let image = common::build_config(
        &certified(Some(CERTIFICATE), &[REVOKED]),
        &OpensshPackaging::default(),
    );
    let client = text(&image, "/etc/ssh/ssh_config.d/10-atomos.conf");
    // A name the `Host` block names: its first pattern, a wildcard's star
    // made a machine's name.
    let host = client
        .lines()
        .find_map(|line| line.strip_prefix("Host "))
        .and_then(|patterns| patterns.split_whitespace().next())
        .map_or_else(
            || panic!("no Host block:\n{client}"),
            |pattern| pattern.replace('*', "gw"),
        );
    let temporary = tempfile::Builder::new()
        .prefix("ssh-client")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let configuration = at.join("10-atomos.conf");
    std::fs::write(&configuration, &client).expect("written");

    let read = atomos_testkit::run::pinned("ssh")
        .arg("-G")
        .arg("-F")
        .arg(&configuration)
        .arg(&host)
        .output()
        .expect("unshare runs");
    let said = String::from_utf8_lossy(&read.stdout);
    assert!(
        read.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&read.stderr)
    );
    for (keyword, list) in [
        ("kexalgorithms", ssh.key_exchange),
        ("ciphers", ssh.ciphers),
        ("macs", ssh.macs),
    ] {
        let line = format!("{keyword} {list}");
        assert!(
            said.lines().any(|read| read == line),
            "{line:?} in:\n{said}"
        );
    }

    let (mut sshd, port, log) = classical_server(at);
    let tried = atomos_testkit::run::pinned("ssh")
        .arg("-F")
        .arg(&configuration)
        .args([
            "-o",
            "HostName=127.0.0.1",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
        ])
        .arg("-p")
        .arg(port.to_string())
        .arg(&host)
        .arg("true")
        .stdin(std::process::Stdio::null())
        .output();
    let _ = sshd.kill();
    let _ = sshd.wait();
    let tried = tried.expect("unshare runs");
    let told = String::from_utf8_lossy(&tried.stderr);
    assert!(
        !tried.status.success()
            && told
                .contains("no matching key exchange method found. Their offer: curve25519-sha256"),
        "a server of a classical key exchange alone was not refused for it:\n{told}\n{}",
        std::fs::read_to_string(&log).unwrap_or_default()
    );
}

/// An `sshd` of the pinned OpenSSH in `at` that offers a classical key
/// exchange alone, `curve25519-sha256`, on a port of 127.0.0.1 proven its
/// own: the server, its port and the file its words go to.
fn classical_server(at: &std::path::Path) -> (std::process::Child, u16, std::path::PathBuf) {
    use atomos_testkit::listening::{self, Transport};
    let key = at.join("host_key");
    let made = atomos_testkit::run::pinned("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f"])
        .arg(&key)
        .output()
        .expect("unshare runs");
    assert!(
        made.status.success(),
        "a host key for the occasion: {made:?}"
    );
    let file = at.join("sshd_config");
    let log = at.join("sshd.log");
    let sshd = listening::started(
        Transport::Tcp,
        |port| {
            std::fs::write(
                &file,
                format!(
                    "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\n\
                     PerSourcePenalties no\nKexAlgorithms curve25519-sha256\n",
                    key.display(),
                    at.join("sshd.pid").display()
                ),
            )?;
            atomos_testkit::run::pinned_orphanless("/usr/sbin/sshd")
                .args(["-D", "-e", "-f"])
                .arg(&file)
                .stderr(std::fs::File::create(&log)?)
                .spawn()
        },
        std::process::Child::id,
    );
    let (sshd, port) = match sshd {
        Ok(started) => started,
        Err(error) => panic!("{}", atomos_error::said(&error)),
    };
    (sshd, port, log)
}

/// Verifies: REQ-SEC-16. Technique: partition. Oracle: observation.
///
/// A machine where an administrator holds `diagnostics` (decision 0096),
/// as Debian's own `sshd` reads the file: it lets in exactly the accounts
/// `ssh.users` names -- the right is no account here -- with the terminal
/// and SFTP, sshd's own, whole for the person, and every SFTP request of
/// any other account refused by the main part.
#[test]
#[ignore = "an oracle: needs the pinned /usr/sbin/sshd and ssh-keygen, and the mechanism stage runs it"]
fn sshd_gives_sftp_to_the_persons_alone() {
    let reader = Reader::new();
    let image = common::build_config(&administered(), &OpensshPackaging::default());
    let subsystems = |read: &str| -> Vec<String> {
        read.lines()
            .filter(|line| line.starts_with("subsystem "))
            .map(str::to_owned)
            .collect()
    };
    let nick = reader.read_for(&text(&image, CONFIGURATION), "nick");
    let allowed: Vec<&str> = nick
        .lines()
        .filter_map(|line| line.strip_prefix("allowusers "))
        .flat_map(str::split_whitespace)
        .collect();
    assert_eq!(allowed, ["nick"], "{nick}");
    for line in ["authorizedkeysfile /etc/atomos/ssh/%u", "permittty yes"] {
        assert!(nick.lines().any(|said| said == line), "{line:?}:\n{nick}");
    }
    assert_eq!(
        subsystems(&nick),
        ["subsystem sftp internal-sftp"],
        "{nick}"
    );
    let dora = reader.read_for(&text(&image, CONFIGURATION), "dora");
    assert_eq!(
        subsystems(&dora),
        ["subsystem sftp internal-sftp -p none"],
        "{dora}"
    );
}

/// A command line of a unit as systemd splits it into words: at blanks,
/// and a word in double quotes whole, a backslash taking the meaning from
/// the character after it -- what the unit module writes, read back.
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut characters = line.chars();
    while let Some(first) = characters.find(|c| *c != ' ') {
        let mut word = String::new();
        if first == '"' {
            while let Some(c) = characters.next() {
                match c {
                    '"' => break,
                    '\\' => word.extend(characters.next()),
                    c => word.push(c),
                }
            }
        } else {
            word.push(first);
            for c in characters.by_ref() {
                if c == ' ' {
                    break;
                }
                word.push(c);
            }
        }
        out.push(word.replace("%%", "%"));
    }
    out
}

/// What the host key agent's unit runs, as its words.
fn unit_commands(unit: &str, directive: &str) -> Vec<Vec<String>> {
    unit.lines()
        .filter_map(|line| line.strip_prefix(directive))
        .map(words)
        .collect()
}

/// The host key agent's unit run as systemd runs it, its paths moved into
/// a directory of a test's own and its programs the image's, Debian's,
/// pinned and laid over the machine's own (decision 0077): what each step
/// answered.
struct Agent {
    /// The words the unit's program runs, which fork once the socket is bound.
    forked: Option<std::process::Output>,
    /// `ssh-add -l` the moment that program has ended.
    empty: Option<std::process::Output>,
    /// The process the agent is, as the program said.
    pid: String,
    /// What runs once it is up.
    after: Vec<Option<std::process::Output>>,
    /// `ssh-add -L` once that has run.
    held: Option<std::process::Output>,
    /// The public half written beside the name `sshd` is told.
    named: String,
}

/// The program, the pinned environment's, run by its words, each moved by
/// `here`, in `environment`: what it answered, or nothing where it could not
/// be started.
fn run_by_its_words(
    argv: &[String],
    here: &dyn Fn(&str) -> String,
    environment: &[(String, String)],
) -> Option<std::process::Output> {
    let argv: Vec<String> = argv.iter().map(|word| here(word)).collect();
    atomos_testkit::run::pinned(argv.first()?)
        .args(&argv[1..])
        .envs(environment.iter().cloned())
        .stdin(std::process::Stdio::null())
        .output()
        .ok()
}

/// What the pinned `ssh-add` answers, asked of the agent at `socket`.
fn asked_of_the_agent(
    socket: &std::path::Path,
    arguments: &[&str],
) -> Option<std::process::Output> {
    atomos_testkit::run::pinned("ssh-add")
        .args(arguments)
        .env("SSH_AUTH_SOCK", socket)
        .output()
        .ok()
}

/// What a client, the pinned `ssh-keyscan`, is shown asking the server on
/// `port` for its Ed25519 key.
fn scanned(port: u16) -> Option<std::process::Output> {
    atomos_testkit::run::pinned("ssh-keyscan")
        .args(["-T", "10", "-t", "ed25519", "-p"])
        .arg(port.to_string())
        .arg("127.0.0.1")
        .output()
        .ok()
}

/// The agent's `unit` started as systemd starts it, its paths moved by
/// `here`: the program, which forks once its socket at `socket` is bound,
/// then what runs once it is up. Nothing here panics once the agent is
/// started: the agent outlives the program that started it, and is stopped
/// by its process, `pid`, whatever is found. What runs after it is of its
/// package or essential, which the environment holds where it holds the
/// agent.
fn the_agent_as_its_unit_runs_it(
    unit: &str,
    here: &dyn Fn(&str) -> String,
    socket: &std::path::Path,
) -> Agent {
    let environment: Vec<(String, String)> = unit
        .lines()
        .filter_map(|line| line.strip_prefix("Environment="))
        .filter_map(|assignment| assignment.split_once('='))
        .map(|(name, value)| (name.to_owned(), here(value)))
        .collect();
    let forked = unit_commands(unit, "ExecStart=")
        .first()
        .and_then(|argv| run_by_its_words(argv, here, &environment));
    let empty = asked_of_the_agent(socket, &["-l"]);
    let pid = forked
        .as_ref()
        .and_then(|forked| {
            String::from_utf8_lossy(&forked.stdout)
                .lines()
                .find_map(|line| line.strip_prefix("SSH_AGENT_PID="))
                .and_then(|rest| rest.split(';').next())
                .map(str::to_owned)
        })
        .unwrap_or_default();
    let after = unit_commands(unit, "ExecStartPost=")
        .iter()
        .map(|argv| run_by_its_words(argv, here, &environment))
        .collect();
    Agent {
        forked,
        empty,
        pid,
        after,
        held: asked_of_the_agent(socket, &["-L"]),
        named: std::fs::read_to_string(here(&format!(
            "{}.pub",
            atomos_config::expectations::SSH_HOST_KEY
        )))
        .unwrap_or_default(),
    }
}

/// The agent's process ended, and waited for until its socket is gone.
fn stopped(pid: &str, socket: &std::path::Path) {
    use atomos_testkit::timeout::Timeout;
    let _ = atomos_testkit::run::command("kill").arg(pid).status();
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while socket.exists() && std::time::Instant::now() < deadline {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): ssh-agent's socket gone after its kill, looked \
                      for every 10 ms; the event it should wait on instead: the agent's end, a \
                      pidfd of it ready (pidfd_open), which needs atomos-syscall among the crate's \
                      test dependencies"
        )]
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// What the pinned `sshd` shows a client, started on `configuration` at
/// `at` -- the whole file, its paths moved -- on a port proven its own, and
/// keeping no client's penalty, so that each answer below is the agent's
/// alone: as it is, once the agent at `socket` is emptied, and once the
/// agent, `pid`, is stopped; and what `sshd` said. The agent is stopped
/// whatever happens.
fn shown_by_sshd(
    at: &std::path::Path,
    configuration: &str,
    pid: &str,
    socket: &std::path::Path,
) -> ([Option<std::process::Output>; 3], String) {
    use atomos_testkit::listening::{self, Transport};
    let file = at.join("sshd_config");
    let log = at.join("sshd.log");
    let sshd = listening::started(
        Transport::Tcp,
        |port| {
            std::fs::write(
                &file,
                format!(
                    "Port {port}\nListenAddress 127.0.0.1\nPidFile {}\nPerSourcePenalties no\n\
                     {configuration}",
                    at.join("sshd.pid").display()
                ),
            )?;
            atomos_testkit::run::pinned_orphanless("/usr/sbin/sshd")
                .args(["-D", "-e", "-f"])
                .arg(&file)
                .stderr(std::fs::File::create(&log)?)
                .spawn()
        },
        std::process::Child::id,
    );
    let Ok((mut sshd, port)) = sshd else {
        stopped(pid, socket);
        let error = sshd.expect_err("not listening");
        panic!("{}", atomos_error::said(&error));
    };
    let seen = scanned(port);
    // Broken twice: the agent holds no key, and then it is not there.
    let _ = asked_of_the_agent(socket, &["-D"]);
    let emptied = scanned(port);
    stopped(pid, socket);
    let gone = scanned(port);
    let _ = sshd.kill();
    let _ = sshd.wait();
    (
        [seen, emptied, gone],
        std::fs::read_to_string(&log).unwrap_or_default(),
    )
}

/// What a program printed, or nothing.
fn printed(output: Option<&std::process::Output>) -> String {
    output.map_or_else(String::new, |ran| {
        String::from_utf8_lossy(&ran.stdout).into_owned()
    })
}

#[test]
#[ignore = "an oracle: needs the pinned /usr/sbin/sshd, ssh-agent, ssh-add, ssh-keygen, ssh-keyscan and sh, and kill, and the mechanism stage runs it"]
fn sshd_signs_through_the_agent_and_a_client_sees_the_key_sshd_never_holds() {
    // A shallow directory (§5d rule 31): ssh-agent binds its
    // socket by its path, which one under the target's could make longer
    // than a socket's path may be.
    let temporary =
        atomos_testkit::shallow::directory("ssh-agent").expect("a directory of the test's own");
    let at = temporary.path();
    let (runtime, credentials) = (at.join("run"), at.join("credentials"));
    for directory in [&runtime, &credentials] {
        std::fs::create_dir(directory).expect("made");
    }
    let here = |word: &str| {
        word.replace(
            "/run/credentials/atomos-ssh-host-key-agent.service",
            &credentials.display().to_string(),
        )
        .replace(
            "/run/atomos-ssh-host-key-agent",
            &runtime.display().to_string(),
        )
    };
    // The key the agent is given, as systemd gives it: a file of the key's
    // name alone, nothing beside it.
    let key = credentials.join("ssh_host_ed25519_key");
    let made = atomos_testkit::run::pinned("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f"])
        .arg(&key)
        .output()
        .expect("unshare runs");
    assert!(made.status.success(), "a host key for the occasion");
    let public = std::fs::read_to_string(key.with_extension("pub")).expect("its public half");
    std::fs::remove_file(key.with_extension("pub")).expect("taken away");
    let body = |line: &str| {
        line.split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    };

    let image = common::build_on(PROJECT, &keeping(), &OpensshPackaging::default());
    let unit = text(&image, AGENT);
    let socket = runtime.join("socket");
    let agent = the_agent_as_its_unit_runs_it(&unit, &here, &socket);
    let ([seen, emptied, gone], said) = shown_by_sshd(
        at,
        &included_from(&here(&text(&image, CONFIGURATION)), at),
        &agent.pid,
        &socket,
    );

    // As systemd starts it: the program forks once its socket is bound, so
    // the agent answers the moment it has ended -- 1, holding no key yet; 2
    // would be no agent there.
    let succeeded = |output: &Option<std::process::Output>| {
        output.as_ref().is_some_and(|ran| ran.status.success())
    };
    assert!(succeeded(&agent.forked), "{:?}", agent.forked);
    assert!(!agent.pid.is_empty(), "{:?}", agent.forked);
    assert_eq!(
        agent.empty.as_ref().and_then(|ran| ran.status.code()),
        Some(1),
        "the agent did not answer as its program ended: {:?}",
        agent.empty
    );
    // Then the key added, and its public half written where sshd is told.
    assert_eq!(agent.after.len(), 2, "{unit}");
    for ran in &agent.after {
        assert!(succeeded(ran), "{ran:?}");
    }
    assert_eq!(body(&printed(agent.held.as_ref())), body(&public));
    assert_eq!(
        body(&agent.named),
        body(&public),
        "sshd is told another key"
    );
    // A client is shown the key the agent holds: sshd signed with it. Each
    // line a key, after the banner said as a comment.
    let keys = |output: &Option<std::process::Output>| -> Vec<String> {
        printed(output.as_ref())
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                line.split_whitespace()
                    .skip(1)
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect()
    };
    assert_eq!(keys(&seen), [body(&public)], "{seen:?}\n{said}");
    // Broken: an agent that holds no key signs nothing, and neither does one
    // that is not there -- sshd has nothing else to sign with, and says why.
    for (broken, reason) in [
        (&emptied, "agent refused operation"),
        (&gone, "Could not connect to agent"),
    ] {
        assert!(keys(broken).is_empty(), "a key was shown: {broken:?}");
        assert!(said.contains(reason), "{reason:?} is not in:\n{said}");
    }
}

/// Whether `systemd-analyze security --offline` -- the image's, Debian's,
/// pinned and laid over the machine's own (decision 0077) -- scores `unit`
/// in the tree at `root` at `threshold` tenths or under, and the line that
/// says its score.
fn scored_under(root: &std::path::Path, unit: &str, threshold: u32) -> (bool, String) {
    let out = atomos_testkit::run::pinned("systemd-analyze")
        .arg("security")
        .arg("--offline=true")
        .arg(format!("--root={}", root.display()))
        .arg(format!("--threshold={threshold}"))
        .arg(unit)
        .output()
        .expect("unshare runs");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_default()
        .to_owned();
    (out.status.success(), score)
}

/// Verifies: REQ-SEC-152, STD-SEC-32. Requirement: the unit that makes the
/// host key -- Debian's, root without a capability, reaching `/etc/ssh` and
/// a local socket and nothing else under the drop-ins this build lays over
/// it -- is scored at the ceiling its hardening drop-in derives, and not a
/// tenth under it, while Debian's unit alone is over it. Technique:
/// boundary values at the derived ceiling. Oracle: `systemd-analyze
/// security --offline` of Debian's unit and the drop-ins, held to the
/// derivation's offline reading (`systemd::exposure`), as the hardened
/// daemons' oracle holds theirs.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_unit_that_makes_the_key_at_the_ceiling_it_derives() {
    use atomos_modules::systemd::exposure::{Reading, exposure_read};
    let image = common::build_on(PROJECT, &keeping(), &OpensshPackaging::default());
    let debian = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/units/sshd-keygen.service"),
    )
    .expect("Debian's unit");
    let directory = "/etc/systemd/system/sshd-keygen.service.d";
    let names = [
        "10-atomos.conf",
        "20-atomos-ed25519.conf",
        "90-atomos-hardening.conf",
    ];
    let drop_ins: Vec<String> = names
        .iter()
        .map(|name| text(&image, &format!("{directory}/{name}")))
        .collect();
    let mut read = vec![debian.as_str()];
    read.extend(drop_ins.iter().map(String::as_str));
    let ceiling = exposure_read(&read, Reading::Offline).0;
    let laid = |with_drop_ins: bool| {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-sshd-keygen-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the call's own");
        let root = temporary.path();
        let units = root.join("usr/lib/systemd/system");
        std::fs::create_dir_all(&units).expect("made");
        std::fs::write(units.join("sshd-keygen.service"), &debian).expect("Debian's unit");
        if with_drop_ins {
            std::fs::create_dir_all(root.join(&directory[1..])).expect("made");
            for (name, drop_in) in names.iter().zip(&drop_ins) {
                std::fs::write(root.join(&directory[1..]).join(name), drop_in).expect("written");
            }
        }
        temporary
    };
    let (bare, hardened) = (laid(false), laid(true));
    let (bare_passes, bare_score) = scored_under(bare.path(), "sshd-keygen.service", ceiling);
    let (passes, score) = scored_under(hardened.path(), "sshd-keygen.service", ceiling);
    assert!(
        !bare_passes,
        "Debian's unit alone is under {ceiling}, or the ceiling proves nothing: {bare_score}"
    );
    assert!(passes, "over the ceiling it derives, {ceiling}: {score}");
    let (just_under, _) = scored_under(
        hardened.path(),
        "sshd-keygen.service",
        ceiling.saturating_sub(1),
    );
    assert!(
        ceiling == 0 || !just_under,
        "under the ceiling it derives, {ceiling}: {score}"
    );
    eprintln!("sshd-keygen.service: {bare_score} / {score}");
}

/// The ceiling `file` of `image` says, in tenths, and the tree of its own it
/// is laid out in for `systemd-analyze`.
fn laid_with_its_ceiling(image: &Rootfs, file: &str, prefix: &str) -> (u32, tempfile::TempDir) {
    let own = text(image, file);
    let ceiling = atomos_modules::systemd::exposure::said(&own)
        .unwrap_or_else(|| panic!("{file} says no ceiling"))
        .0;
    let temporary = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let root = temporary.path();
    std::fs::create_dir_all(root.join(&file[1..]).parent().expect("a directory")).expect("made");
    std::fs::write(root.join(&file[1..]), own).expect("written");
    (ceiling, temporary)
}

/// Verifies: REQ-SEC-152, STD-SEC-32. Requirement: the host key agent's
/// unit -- a user of the moment with no network, no capability and no
/// device, a local socket its one way out -- is scored at the ceiling it
/// says, and not a tenth under it, with the key kept and without.
/// Technique: boundary values at the ceiling each build writes. Oracle:
/// `systemd-analyze security --offline`, systemd 257's own assessment.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_host_key_agent_at_the_ceiling_it_says() {
    for source in [GRANTED.to_owned(), keeping()] {
        let image = common::build_on(PROJECT, &source, &OpensshPackaging::default());
        let (ceiling, tree) = laid_with_its_ceiling(&image, AGENT, "atomos-ssh-agent-");
        let unit = "atomos-ssh-host-key-agent.service";
        let (passes, score) = scored_under(tree.path(), unit, ceiling);
        assert!(passes, "over the ceiling it says, {ceiling}: {score}");
        let (just_under, _) = scored_under(tree.path(), unit, ceiling.saturating_sub(1));
        assert!(
            ceiling == 0 || !just_under,
            "under the ceiling it says, {ceiling}: {score}"
        );
        eprintln!("{score}");
    }
}

/// Verifies: REQ-SEC-152, STD-SEC-32. Requirement: each unit of the sealed
/// host key -- root, with the TPM alone of the devices or none, no socket,
/// no capability and nothing written but the key's directory under
/// `/run`, the sealed key's directory, or the ESP's directory of atomos's to make it -- is scored at
/// the ceiling it says, and not a tenth under it. Technique: boundary
/// values at the ceiling each unit says. Oracle: `systemd-analyze security
/// --offline`, systemd 257's own assessment.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_units_of_the_sealed_host_key_at_the_ceilings_they_say() {
    let image = common::build_on(PROJECT, GRANTED, &OpensshPackaging::default());
    for (unit, file) in [
        (OPEN_UNIT, OPEN),
        (SEAL_UNIT, SEAL),
        ("atomos-ssh-host-key-directory.service", DIRECTORY),
    ] {
        let (ceiling, tree) = laid_with_its_ceiling(&image, file, "atomos-ssh-sealed-");
        let (passes, score) = scored_under(tree.path(), unit, ceiling);
        assert!(
            passes,
            "{unit}: over the ceiling it says, {ceiling}: {score}"
        );
        let (just_under, _) = scored_under(tree.path(), unit, ceiling.saturating_sub(1));
        assert!(
            ceiling == 0 || !just_under,
            "{unit}: under the ceiling it says, {ceiling}: {score}"
        );
        eprintln!("{unit}: {score}");
    }
}

// --- the administrators' rights at the machine (decision 0096) ------------

/// [`GRANTED`], the machine `gw` at berlin, of a project whose owner is
/// `tester`, holding `full`, and where dora holds `diagnostics` at berlin
/// alone.
fn administered() -> atomos_config::schema::Config {
    use atomos_vault::administrator::rights::{Grant, Right, Scope};
    holding(
        "berlin",
        &[(
            "dora",
            Grant {
                right: Right::Diagnostics,
                scope: Scope::Sites(["berlin".to_owned()].into()),
            },
        )],
    )
}

/// [`GRANTED`], the machine `gw` at `site` -- berlin or hamburg -- of a
/// project of two machines, gw and nas at hamburg, whose owner is
/// `tester` and which admits `others` beside them, each by name with the
/// one right they hold: read and assembled as `atomos validate` reads a
/// machine, each admission signed (decision 0096).
fn holding(
    site: &str,
    others: &[(&str, atomos_vault::administrator::rights::Grant)],
) -> atomos_config::schema::Config {
    let project = common::administrators::admitting_others(
        &format!(
            "{PROJECT}sites:\n  - name: berlin\n    timezone: Europe/Berlin\n  - name: \
             hamburg\n    timezone: Europe/Berlin\nname: office\nmachines:\n  - name: gw\n    \
             instances: one\n    site: {site}\n  - name: nas\n    instances: one\n    site: \
             hamburg\n"
        ),
        others,
    );
    common::projects::machine(&project, "gw", GRANTED)
        .unwrap_or_else(|error| panic!("{}\n{project}", atomos_error::said(&error)))
}

/// The accounts `written`, an `sshd` configuration, lets in, in its order.
fn allowed_in(written: &str) -> Vec<&str> {
    written
        .lines()
        .filter_map(|line| line.strip_prefix("AllowUsers "))
        .collect()
}

#[test]
fn a_right_held_here_leaves_the_module_its_declared_steps_and_places_alone() {
    // Decision 0096: a right admits an administrator to what reads the
    // machine from afar, and is no account at it. tester holds `full` and
    // dora `diagnostics` at berlin, where gw is: the module's steps are the
    // server's and the login's, each writing what it declares and nothing
    // else, and none of what it writes is a program.
    use atomos_modulekit::effects::{Place, Places};
    let config = administered();
    let built = common::built_assembled(config);
    let ssh: Vec<(&plan::Planned, &std::collections::BTreeSet<String>)> = built
        .plan
        .steps
        .iter()
        .zip(&built.report.wrote)
        .filter(|(planned, _)| planned.module == atomos_modules::ssh::ID)
        .collect();
    let said: Vec<&str> = ssh
        .iter()
        .map(|(planned, _)| planned.step.summary.as_str())
        .collect();
    assert_eq!(said, ["Install OpenSSH server", "Allow SSH login: nick"]);
    // What each writes is a file of no program: the server's step runs the
    // package facility, which may write anything, and none of what the
    // module writes beside it can be run.
    for (planned, wrote) in &ssh {
        let programs: Vec<&String> = wrote
            .iter()
            .filter(|path| {
                built
                    .image
                    .entries()
                    .get(path.as_str())
                    .is_some_and(|entry| {
                        matches!(entry.content, Content::File(_)) && entry.mode & 0o111 != 0
                    })
            })
            .collect();
        assert_eq!(programs, Vec::<&String>::new(), "{}", planned.step.summary);
    }
    let [(server, _), (login, wrote)] = ssh.as_slice() else {
        unreachable!("two steps, said above");
    };
    assert_eq!(server.step.writes, Some(Places::Everything));
    // The login's step declares the configuration alone, and writes it alone.
    let configuration = CONFIGURATION.trim_start_matches('/');
    assert_eq!(
        login.step.writes,
        Some(Places::nothing().and(Place::path(configuration)))
    );
    assert_eq!(
        wrote.iter().map(String::as_str).collect::<Vec<_>>(),
        [configuration]
    );
    // And where the project has an SSH host authority, the third declared
    // step is the trust in it.
    let mut trusting = administered();
    trusting.ssh_hosts.authority =
        Some(atomos_vault::ssh::host_key(AUTHORITY).expect("the authority's public half"));
    let registry = atomos_modules::registry().expect("it registers");
    let planned = plan::derive(&trusting, &registry, &Auxiliary::new()).expect("a plan");
    let said: Vec<String> = plan::steps_of(&planned, atomos_modules::ssh::ID)
        .iter()
        .map(|planned| planned.step.summary.clone())
        .collect();
    let authority = atomos_vault::ssh::host_key(AUTHORITY).expect("the authority's public half");
    assert_eq!(
        said,
        [
            "Install OpenSSH server".to_owned(),
            "Allow SSH login: nick".to_owned(),
            format!("Trust the SSH host authority {}", authority.fingerprint()),
        ]
    );
}

#[test]
fn the_login_configuration_where_an_administrator_holds_diagnostics_is_its_golden_copy() {
    // The configuration sshd reads, for the machine where dora holds
    // `diagnostics`: `ssh.users` alone allowed, and after the host key's
    // lines the persons' SFTP alone.
    let built = common::built_assembled(administered());
    let written = built.text(CONFIGURATION);
    assert_eq!(allowed_in(&written), ["nick"]);
    common::golden_text(
        "ssh/administered-diagnostics",
        &format!("== {CONFIGURATION}\n{written}"),
    );
}

/// The accounts, groups and passwords of `config`'s image.
fn accounts_of(config: &atomos_config::schema::Config) -> [String; 3] {
    let image = common::build_config(config, &OpensshPackaging::default());
    ["/etc/passwd", "/etc/group", "/etc/shadow"].map(|path| text(&image, path))
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Whatever rights the administrators the project admits hold, on
    /// whichever of its machines or sites, and wherever the machine is:
    /// `sshd` lets in exactly the accounts `ssh.users` names, in its order,
    /// and the image's accounts are those of the same machine whose project
    /// admits its owner alone (decision 0096).
    #[test]
    fn whatever_the_administrators_hold_sshd_allows_ssh_users_exactly(
        granted in proptest::collection::vec(
            (
                proptest::sample::select(atomos_vault::administrator::rights::Right::ALL.to_vec()),
                proptest::sample::select(vec![
                    "project",
                    "machine gw",
                    "machine nas",
                    "site berlin",
                    "site hamburg",
                ]),
            ),
            0..4,
        ),
        site in proptest::sample::select(vec!["berlin", "hamburg"]),
    ) {
        use atomos_vault::administrator::rights::{Grant, Right, Scope};
        let names = ["ada", "bert", "carl", "dora"];
        let grants: Vec<(&str, Grant)> = names
            .iter()
            .zip(&granted)
            .map(|(name, (right, scope))| {
                let one = |set: &str| [set.to_owned()].into();
                // `full` is held on the whole project or not at all.
                let scope = match (right, scope.split_once(' ')) {
                    (Right::Full, _) | (_, None) => Scope::Project,
                    (_, Some(("machine", machine))) => Scope::Machines(one(machine)),
                    (_, Some((_, site))) => Scope::Sites(one(site)),
                };
                (*name, Grant { right: *right, scope })
            })
            .collect();
        let config = holding(site, &grants);
        let declared: Vec<String> = config
            .ssh
            .as_ref()
            .expect("ssh is on")
            .users
            .value
            .iter()
            .map(|granted| granted.user.value.clone())
            .collect();
        let image = common::build_config(&config, &OpensshPackaging::default());
        let written = text(&image, CONFIGURATION);
        proptest::prop_assert_eq!(allowed_in(&written), declared);
        let accounts = ["/etc/passwd", "/etc/group", "/etc/shadow"].map(|path| text(&image, path));
        proptest::prop_assert_eq!(accounts, accounts_of(&holding(site, &[])));
    }
}

// --- the project's SSH host authority (decision 0268) --------------------

/// The machine of [`GRANTED`] told what a build binds of the project's SSH
/// host authority: its public half, the keys revoked, and -- where given --
/// the machine's certificate.
fn certified(certificate: Option<&str>, revoked: &[&str]) -> atomos_config::schema::Config {
    let mut config = common::on(PROJECT, GRANTED);
    config.ssh_hosts.authority =
        Some(atomos_vault::ssh::host_key(AUTHORITY).expect("the authority's public half"));
    config.ssh_hosts.revoked = revoked
        .iter()
        .map(|key| atomos_vault::ssh::host_key(key).expect("a key"))
        .collect();
    config.ssh_hosts.certificate = certificate.map(str::to_owned);
    config
}

/// A public half for the authority, and two host keys, each real.
const AUTHORITY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF2UfL2IffZcbVWK7xZA38MLGBPs+MlG9L7kB8Hsu/So";
const REVOKED: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOdiMRjTDPBWOZAP+b8PFBlwCcI94ghGc7M9oiBsTLKp";
const ALSO_REVOKED: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILE4dtw96ltaO7nn+jhuuqRrzOYjYN6Ubyt7acsDA+l0";

/// What the image carries as the machine's certificate: a line as the
/// build binds it, which the module writes as it is.
const CERTIFICATE: &str =
    "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t";

#[test]
fn a_tree_in_the_way_of_the_certificate_or_the_revocation_list_is_said_by_name() {
    // A directory where a file of the authority's goes: refused, and the
    // module says which file rather than that something went wrong.
    for (in_the_way, said) in [
        (
            "/etc/atomos/ssh-host-certificate.pub/in-the-way",
            "the host certificate",
        ),
        (
            "/etc/atomos/ssh-revoked-hosts.krl/in-the-way",
            "the revocation list",
        ),
    ] {
        let mut image = common::image();
        image
            .write(in_the_way, b"in the way", 0o644)
            .expect("a directory in the way");
        let why = common::try_build_into(
            &mut image,
            &certified(Some(CERTIFICATE), &[REVOKED]),
            &OpensshPackaging::default(),
        )
        .expect_err("nothing is written over a directory");
        assert!(why.contains(said), "{in_the_way}: {why}");
    }
}

#[test]
fn a_certified_machine_shows_its_certificate_and_trusts_the_authority_refusing_the_revoked() {
    let config = certified(Some(CERTIFICATE), &[REVOKED, ALSO_REVOKED]);
    let image = common::build_config(&config, &OpensshPackaging::default());

    let written = text(&image, CONFIGURATION);
    assert!(
        written.contains("\nHostCertificate /etc/atomos/ssh-host-certificate.pub\n"),
        "{written}"
    );
    assert!(
        written.find("HostCertificate") > written.find("HostKeyAgent"),
        "after the key it certifies, and before any Match block"
    );
    assert_eq!(
        text(&image, "/etc/atomos/ssh-host-certificate.pub"),
        format!("{CERTIFICATE}\n")
    );
    let file = image
        .entry("/etc/atomos/ssh-host-certificate.pub")
        .expect("there");
    assert_eq!(file.mode & 0o7777, 0o644, "public, as the key's .pub is");
    assert_eq!(file.owner, Owner::ROOT);

    // Every name of the project, the domain below them, the authority.
    let known = text(&image, "/etc/ssh/ssh_known_hosts");
    assert!(
        known.ends_with(&format!(
            "@cert-authority {} {AUTHORITY}\n",
            config.ssh_hosts.patterns.join(",")
        )),
        "{known}"
    );
    assert_eq!(
        config.ssh_hosts.patterns,
        ["*.home.arpa"],
        "below the domain alone"
    );
    let client = text(&image, "/etc/ssh/ssh_config.d/10-atomos.conf");
    // Every key held to the list, and the project's machines taken by their
    // certificates alone: never offered to be trusted.
    assert!(
        client.starts_with(&format!(
            "# Written by atomos: the project's SSH host keys revoked, and its machines never \
             taken on trust (decision 0268).\n# Changes here are replaced on the next build; \
             change the configuration instead.\nRevokedHostKeys \
             /etc/atomos/ssh-revoked-hosts.krl\n\nHost {}\n    StrictHostKeyChecking yes\n",
            config.ssh_hosts.patterns.join(" ")
        )),
        "{client}"
    );
    let list = image
        .read("/etc/atomos/ssh-revoked-hosts.krl")
        .expect("the revocation list");
    let revoked: Vec<atomos_vault::administrator::PublicKey> = [REVOKED, ALSO_REVOKED]
        .iter()
        .map(|key| atomos_vault::ssh::host_key(key).expect("a key"))
        .collect();
    assert_eq!(
        list,
        atomos_vault::ssh::revocation_list(&revoked, "the project's SSH host keys revoked")
            .expect("a list"),
        "both keys, as the list writes them"
    );
}

#[test]
fn during_a_rotation_s_transition_the_authority_it_replaced_is_trusted_beside_the_new_one() {
    // The authority a rotation replaced: what a machine not built again
    // since still shows a certificate of.
    let mut config = certified(Some(CERTIFICATE), &[]);
    config.ssh_hosts.previous_authority =
        Some(atomos_vault::ssh::host_key(ALSO_REVOKED).expect("a key"));
    let image = common::build_config(&config, &OpensshPackaging::default());
    let patterns = config.ssh_hosts.patterns.join(",");
    assert!(
        text(&image, "/etc/ssh/ssh_known_hosts").ends_with(&format!(
            "(decision 0268).\n# Changes here are replaced on the next build; change the \
             configuration instead.\n@cert-authority {patterns} {AUTHORITY}\n@cert-authority \
             {patterns} {ALSO_REVOKED}\n"
        )),
        "both, and nothing else"
    );
    // The transition over: the new one alone.
    let image = common::build_config(
        &certified(Some(CERTIFICATE), &[]),
        &OpensshPackaging::default(),
    );
    assert!(text(&image, "/etc/ssh/ssh_known_hosts").ends_with(&format!(
        "configuration instead.\n@cert-authority {patterns} {AUTHORITY}\n"
    )));
}

#[test]
fn a_machine_whose_key_is_not_certified_yet_trusts_the_authority_and_shows_no_certificate() {
    let image = common::build_config(&certified(None, &[]), &OpensshPackaging::default());
    let written = text(&image, CONFIGURATION);
    assert!(!written.contains("HostCertificate"), "{written}");
    assert!(!image.exists("/etc/atomos/ssh-host-certificate.pub"));
    assert!(
        text(&image, "/etc/ssh/ssh_known_hosts").contains("@cert-authority"),
        "it trusts the others all the same"
    );
    assert_eq!(
        image.read("/etc/atomos/ssh-revoked-hosts.krl"),
        Some(
            &atomos_vault::ssh::revocation_list(&[], "the project's SSH host keys revoked")
                .expect("a list")[..]
        ),
        "an empty list: the client's setting names a list that is there"
    );
}

#[test]
fn without_an_authority_the_image_trusts_none_and_without_ssh_has_none_of_it() {
    let image = common::build_on(PROJECT, GRANTED, &OpensshPackaging::default());
    for path in [
        "/etc/ssh/ssh_known_hosts",
        "/etc/ssh/ssh_config.d/10-atomos.conf",
        "/etc/atomos/ssh-revoked-hosts.krl",
        "/etc/atomos/ssh-host-certificate.pub",
    ] {
        assert!(
            !image.exists(path),
            "{path}: no authority, nothing to trust"
        );
    }
    let mut config = common::on(PROJECT, WITHOUT);
    config.ssh_hosts.authority = Some(atomos_vault::ssh::host_key(AUTHORITY).expect("a key"));
    let image = common::build_config(&config, &OpensshPackaging::default());
    assert!(
        !image.exists("/etc/ssh/ssh_known_hosts"),
        "no SSH, no client of the project's machines"
    );
}

#[test]
fn a_new_certificate_or_a_key_revoked_is_a_new_plan() {
    let registry = atomos_modules::registry().expect("it registers");
    let keys_of = |config: &atomos_config::schema::Config| -> Vec<atomos_engine::keys::Key> {
        let plan = plan::derive(config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, atomos_modules::ssh::ID)
            .iter()
            .map(|planned| planned.key)
            .collect()
    };
    let before = keys_of(&certified(Some(CERTIFICATE), &[]));
    assert_ne!(
        before,
        keys_of(&certified(Some(&format!("{CERTIFICATE}AAAA")), &[])),
        "a certificate issued again is built again"
    );
    assert_ne!(
        before,
        keys_of(&certified(Some(CERTIFICATE), &[REVOKED])),
        "a key revoked is built again"
    );
    let mut rotated = certified(Some(CERTIFICATE), &[]);
    rotated.ssh_hosts.previous_authority =
        Some(atomos_vault::ssh::host_key(ALSO_REVOKED).expect("a key"));
    assert_ne!(
        before,
        keys_of(&rotated),
        "an authority trusted through a transition is built again"
    );
}
