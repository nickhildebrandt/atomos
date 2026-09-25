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
//! ## What this module takes away again
//!
//! Installing `openssh-server` brings two things with it that this project
//! does not want, and neither of them can be undone with a configuration line:
//!
//! - **The host keys the package generated.** They were made in the build
//!   sandbox, so they would be the same on every machine built from this
//!   configuration — one stolen disk and every other machine's traffic is
//!   readable. They are removed from the image, and the package's own
//!   `sshd-keygen.service` is enabled instead, so this machine makes its own
//!   (master prompt section 25). How long they survive is the storage
//!   question and not settled — see [Q-039](../../../docs/QUESTIONS.md).
//!
//!   That unit asks `ConditionFirstBoot`, which is a question about the
//!   *machine*, and the question here is about the *keys*: this image ships
//!   none, whatever systemd thinks about how often this machine has started.
//!   A drop-in replaces the one condition with the one that is true exactly
//!   when there is nothing to answer with. Found by booting an image whose
//!   `sshd` said `no hostkeys available -- exiting` five times.
//! - **The SFTP subsystem.** The master prompt says SFTP only on explicit
//!   request, and there is nothing to request it with, so it is off. It cannot
//!   be switched off in a drop-in: `Subsystem` may be defined once, and a
//!   second definition makes `sshd` refuse to start at all. So what goes is
//!   the program behind it — which an image can do and a configuration file
//!   cannot.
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
use atomos_config::schema::KeySource;
use atomos_modulekit::{Build, Error, Module, Rootfs, Step};

use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile};
use crate::{account, packages, users};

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

/// Where this project corrects the one thing that unit asks the wrong
/// question about.
const KEYGEN_DROP_IN: &str = "/etc/systemd/system/sshd-keygen.service.d/10-atomos.conf";

/// Where this project's settings go.
const CONFIGURATION: &str = "/etc/ssh/sshd_config.d/10-atomos.conf";

/// The program behind the SFTP subsystem, which is how SFTP is turned off.
const SFTP_SERVER: &str = "/usr/lib/openssh/sftp-server";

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
        "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256",
    ),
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

    fn after(&self) -> &'static [&'static str] {
        // After the accounts, because the accounts are what this lets in, and
        // after the packages so that two apt runs in one build happen in an
        // order somebody can predict.
        &[
            systemfile::ID,
            systemd::ID,
            apt::ID,
            packages::ID,
            account::ID,
            users::ID,
        ]
    }

    fn steps(&self, config: &Config) -> Result<Vec<Step>, Error> {
        let Some(ssh) = &config.ssh else {
            // SSH is off, which is the default and needs no step. Nothing
            // installs the package and nothing opens the port.
            return Ok(Vec::new());
        };

        for granted in &ssh.users {
            if granted.keys.value == KeySource::Generate {
                return Err(Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "{:?} asks for a key pair to be generated at build time, which is not \
                         built yet: the private half has to reach the person running the build \
                         and nothing else, and how it is handed over is not decided \
                         (docs/QUESTIONS.md, Q-039). Write the public key under the account's \
                         ssh_keys and use `keys: declared`",
                        granted.name.value
                    ),
                });
            }
        }

        let allowed: Vec<&str> = ssh
            .users
            .iter()
            .map(|granted| granted.name.value.as_str())
            .collect();

        Ok(vec![
            Step::new(ID, format!("let {} in over ssh", allowed.join(" and ")))
                .with("users", allowed.join(&SEPARATOR.to_string())),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let Some(allowed) = step.inputs.get("users") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no accounts in it, which the planner does not produce -- \
                          a machine that lets nobody in has no ssh block and so no step"
                    .to_owned(),
            });
        };

        apt::install(
            build,
            &Request {
                packages: vec![PACKAGE.to_owned()],
            },
        )?;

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
        )?;

        take_away_what_the_package_brought(build.image)?;

        systemfile::install(
            build.image,
            &SystemFile {
                path: KEYGEN_DROP_IN.to_owned(),
                contents: "[Unit]\n\
                           # The packaged unit runs only on a first boot, which is a question\n\
                           # about the machine. The question here is about the keys: this image\n\
                           # ships none, because a host key made while building would be the\n\
                           # same on every machine built from one configuration.\n\
                           ConditionFirstBoot=\n\
                           ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key\n"
                    .to_owned(),
                because: "the host keys this image does not ship".to_owned(),
            },
        )?;
        systemd::enable(build.image, KEYGEN, UNIT)?;
        systemd::enable(build.image, UNIT, "multi-user.target")
    }
}

/// Remove what `openssh-server` installed and this project does not want.
///
/// Both are things a configuration file cannot undo, and both are things an
/// image can simply not contain.
fn take_away_what_the_package_brought(image: &mut Rootfs) -> Result<(), Error> {
    // The subsystem cannot be redefined in a drop-in -- a second `Subsystem`
    // line makes sshd refuse to start -- so what goes is the program.
    if image.exists(SFTP_SERVER) {
        image
            .remove(SFTP_SERVER)
            .map_err(|error| Error::tree(ID, "taking the SFTP subsystem out again", error))?;
    }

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
