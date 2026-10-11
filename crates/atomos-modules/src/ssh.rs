// SPDX-License-Identifier: Apache-2.0

//! `ssh` — remote access, off unless the configuration asks for it.
//!
//! There are no hardening knobs here and there will not be any: the
//! configuration from the master prompt — keys only, no root, no legacy
//! ciphers, no forwarding — is not optional and therefore is not a field. The
//! block says **who** may log in and **from where**, and this module decides
//! everything else.
//!
//! Access is never inferred from the presence of keys on an account. A user is
//! allowed in because the `ssh` block says so and for no other reason, which
//! is the difference between a system where access is declared and one where
//! it accumulates.
//!
//! ## The one thing this module takes away
//!
//! Installing `openssh-server` leaves something behind that no configuration
//! line can undo:
//!
//! - **The host keys the package generated.** They were made in the build
//!   sandbox, so they would be the same on every machine built from this
//!   configuration — one stolen disk and every other machine's traffic is
//!   readable. They are removed from the image, and the package's own
//!   `sshd-keygen.service` is enabled instead, so this machine makes its own
//!   (master prompt section 25). Where those keys then live is the runtime
//!   vault, and the order that has to hold for it — the vault open before
//!   anything answers with a host key — is
//!   [the first boot](../../../docs/planning/the-first-boot.md). Until the
//!   vault's runtime half exists, every boot makes a new set.
//!
//!   That unit asks `ConditionFirstBoot`, which is a question about the
//!   *machine*, and the question here is about the *keys*: this image ships
//!   none, whatever systemd thinks about how often this machine has started.
//!   A drop-in replaces the one condition with the one that is true exactly
//!   when there is nothing to answer with. Found by booting an image whose
//!   `sshd` said `no hostkeys available -- exiting` five times.
//!
//! **SFTP stays on**, and the option to turn it off is gone with it
//! ([Q-057](../../../docs/QUESTIONS.md)). It could only have been turned off by
//! deleting the program behind it — `Subsystem` may be defined once, and a second
//! definition makes `sshd` refuse to start — and §12a says nothing a package
//! ships is deleted. A file transfer over a connection that is already
//! authenticated by key, on a machine whose port the firewall decides, is not a
//! gap worth breaking that rule for.
//!
//! ## Where the settings go
//!
//! `/etc/ssh/sshd_config.d/10-atomos.conf`, a fragment in the directory the
//! distribution's own file includes first — never on top of `sshd_config`
//! itself, which is a file the next package upgrade would fight over
//! ([`crate::systemfile`]). `sshd` takes the first value it is given for a
//! keyword, and the include is the first line of Debian's file, so what this
//! writes wins without anything being overwritten.
//!
//! **The port is not configurable.** A non-standard port is obscurity, and the
//! firewall already decides who may reach it — `reachable_from` is a firewall
//! statement and is read by [`crate::firewall`], not here.

use std::fmt::Write as _;

use atomos_config::Config;
use atomos_config::schema::at;
use atomos_modulekit::{Build, Error, Generated, Module, Place, Rootfs, Step};

use crate::apt::{self, Request};
use crate::systemd::{self, Conditions};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "ssh";

/// What answers.
const PACKAGE: &str = "openssh-server";

/// The unit that comes with the package.
const UNIT: &str = "ssh.service";

/// The package's own unit that makes this machine's host keys, and never at
/// build time. It is `WantedBy=ssh.service`, so that is where it is enabled:
/// the keys exist before anything answers with them.
const KEYGEN: &str = "sshd-keygen.service";

/// Where this project's settings go.
const CONFIGURATION: &str = "/etc/ssh/sshd_config.d/10-atomos.conf";

/// What a host key is called, as the key of an entry in the image.
const HOST_KEY: &str = "etc/ssh/ssh_host_";

/// What separates the accounts in a step's inputs. An account name cannot
/// contain one.
const SEPARATOR: char = ' ';

/// The configuration nobody gets to argue with.
///
/// Each line is a decision from the master prompt rather than a default worth
/// having: keys only, no root, no legacy, nothing forwarded. A field for any of
/// them would be a field for turning it off (§12).
const DECIDED: &[(&str, &str)] = &[
    // Keys, and only keys. `AuthenticationMethods` is the one that means it:
    // the others each close a door that PAM could otherwise open.
    ("PubkeyAuthentication", "yes"),
    ("AuthenticationMethods", "publickey"),
    ("PasswordAuthentication", "no"),
    ("KbdInteractiveAuthentication", "no"),
    ("PermitEmptyPasswords", "no"),
    // The one file the keys are in, which `users` writes: OpenSSH's own
    // default reads a second, `authorized_keys2`, which nothing here writes
    // and a copy could -- keys nobody declared, past every check on them.
    ("AuthorizedKeysFile", ".ssh/authorized_keys"),
    // Not as root, ever. There is no key on root's account to log in with
    // either, and both are said rather than one relied on.
    ("PermitRootLogin", "no"),
    // Nothing is carried through this connection but the session itself. A
    // forwarded port is a way into a network for something that was only
    // allowed a shell.
    ("AllowTcpForwarding", "no"),
    ("AllowAgentForwarding", "no"),
    ("AllowStreamLocalForwarding", "no"),
    ("GatewayPorts", "no"),
    ("PermitTunnel", "no"),
    ("X11Forwarding", "no"),
    // The environment a client brings is the client's, and a system that reads
    // it is a system somebody else configures.
    ("PermitUserEnvironment", "no"),
    // Modern algorithms only. Each list is the set OpenSSH itself recommends
    // with everything legacy removed -- and they are written out rather than
    // left to the distribution, because "whatever this build of OpenSSH
    // defaults to" is not a thing anybody can check.
    (
        "KexAlgorithms",
        "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org",
    ),
    (
        "Ciphers",
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com",
    ),
    (
        "MACs",
        "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
    ),
    (
        "PubkeyAcceptedAlgorithms",
        "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,\
         sk-ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256",
    ),
    // A security key signs only when it is touched, whatever an
    // authorized_keys line could say: written out, because the guarantee is
    // the reason such a key is accepted (Q-087).
    ("PubkeyAuthOptions", "touch-required"),
    // A connection that is not a session yet costs the machine something, and
    // a machine on a network anybody can reach gets a lot of them.
    ("MaxAuthTries", "3"),
    ("LoginGraceTime", "20"),
    ("MaxSessions", "4"),
    // A client that has gone away is disconnected rather than held open.
    ("ClientAliveInterval", "300"),
    ("ClientAliveCountMax", "2"),
];

/// The module.
#[derive(Debug)]
pub struct Ssh;

impl Module for Ssh {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(ssh) = &config.ssh else {
            // SSH is off, which is the default and needs no step. Nothing
            // installs the package and nothing opens the port.
            return Ok(Vec::new());
        };

        let allowed: Vec<&str> = ssh
            .users
            .value
            .iter()
            .map(|granted| granted.name.value.as_str())
            .collect();

        // Two steps: the server, which is the same for every configuration
        // that has one, and who may log in, which is what an operator edits --
        // a step of its own the plan can put last, so that letting somebody
        // else in does not install the server again (Q-106).
        Ok(vec![
            apt::installing(Step::new(ID, "Install OpenSSH server"), [PACKAGE])
                .declared("ssh.users", Some(at(&ssh.users))),
            Step::new(ID, format!("Allow SSH login: {}", allowed.join(", ")))
                .reads_nothing()
                .writes(Place::path(CONFIGURATION))
                .with("users", allowed.join(&SEPARATOR.to_string()))
                .declared("ssh.users", Some(at(&ssh.users))),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        // The step that names who may log in writes that; the other installs
        // the server.
        let Some(allowed) = step.inputs.get("users") else {
            return install_the_server(build);
        };

        let mut contents = String::with_capacity(DECIDED.len() * 48);
        for (keyword, value) in DECIDED {
            let _ = writeln!(contents, "{keyword} {value}");
        }
        contents.push_str(
            "\n# Who may log in. Every account that is not named here is refused, whatever\n\
             # keys it has: access is declared, never inherited from a file on an account.\n",
        );
        for account in allowed.split(SEPARATOR).filter(|name| !name.is_empty()) {
            let _ = writeln!(contents, "AllowUsers {account}");
        }

        systemfile::install(
            build.image,
            &SystemFile {
                path: CONFIGURATION.to_owned(),
                contents,
                because: "ssh.users, and the configuration from master prompt section 20"
                    .to_owned(),
            },
        )
    }
}

/// The server, its host keys taken out again, and the unit that makes a
/// machine's own keys on its first boot.
fn install_the_server(build: &mut Build<'_>) -> Result<(), Error> {
    apt::install(
        build,
        &Request {
            packages: vec![PACKAGE.to_owned()],
        },
    )?;
    take_away_what_the_package_brought(build.image)?;

    systemd::condition(
        build.image,
        &Conditions {
            unit: KEYGEN,
            because: &[
                "The packaged unit runs only on a first boot, which is a question",
                "about the machine. The question here is about the keys: this image",
                "ships none, because a host key made while building would be the",
                "same on every machine built from one configuration.",
            ],
            // The packaged unit's two others, asked again.
            asked: &[
                ("ConditionPathIsReadWrite", "/etc/ssh"),
                ("ConditionPathIsSymbolicLink", "!/etc/ssh"),
                ("ConditionPathExists", "!/etc/ssh/ssh_host_ed25519_key"),
            ],
        },
    )?;
    systemd::enable(build.image, KEYGEN, UNIT)?;
    systemd::enable(build.image, UNIT, "multi-user.target")
}

/// Take out the host keys the package's maintainer script made.
///
/// Not a file the package ships -- §12a would refuse that -- but one its script
/// *generated*, inside the build sandbox, which is not a machine. Every image
/// built from one configuration would otherwise carry the same host key.
fn take_away_what_the_package_brought(image: &mut Rootfs) -> Result<(), Error> {
    // The host keys the package's maintainer script generated, inside the
    // build sandbox: identical in every image built from this configuration,
    // which is the one thing a host key may never be.
    let generated: Vec<String> = image
        .entries()
        .keys()
        .filter(|path| path.starts_with(HOST_KEY))
        .map(|path| format!("/{path}"))
        .collect();
    for key in generated {
        image
            .remove(&key)
            .map_err(|error| Error::tree(ID, "taking the packaged host keys out again", error))?;
    }
    Ok(())
}
