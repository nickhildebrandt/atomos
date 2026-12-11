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
//!   (master prompt section 25).
//!
//!   It makes one: Ed25519. Debian's unit runs `ssh-keygen -A`, every kind
//!   it knows, and what a machine makes is as strong as it can be (Q-128); a
//!   drop-in replaces the command, and `sshd` is told the one key it has.
//!
//! - **Where the key lives** is the machine's to say. One with a pool keeps it
//!   ([Q-128](../../../docs/decisions/0033-the-runtime-vault.md)): the first
//!   boot makes it, and the same unit hands it to the keyring once made -- the
//!   keyring keeps it in the vault's runtime half, on the pool, and takes it from
//!   `/etc/ssh` -- and from then on systemd asks the keyring for it whenever
//!   `sshd` starts, into `sshd`'s own credential directory, in memory
//!   (`LoadCredential=`, a drop-in beside Debian's unit, which stays as it
//!   is). The unit that makes keys asks whether the vault holds one, so it is
//!   made once. A machine with no pool keeps nothing (Q-114), and makes its
//!   key anew at every boot. Debian's unit runs under the baseline every unit
//!   of atomos's carries, by a drop-in as well.//!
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

use atomos_config::expectations::{SSH_CIPHERS, SSH_KEX, SSH_MACS};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd::{self, Changed, Conditions, Daemon};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "ssh";

/// What answers.
const PACKAGE: &str = "openssh-server";

/// The unit that comes with the package.
const UNIT: &str = "ssh.service";

/// The package's own unit that makes this machine's host key, and never at
/// build time. It is `WantedBy=ssh.service`, so that is where it is enabled:
/// the key exists before anything answers with it.
const KEYGEN: &str = "sshd-keygen.service";

/// Where this project's settings go.
const CONFIGURATION: &str = "/etc/ssh/sshd_config.d/10-atomos.conf";

/// What a host key is called, as the key of an entry in the image.
const HOST_KEY: &str = "etc/ssh/ssh_host_";

/// The one host key a machine has: Ed25519 alone, as whatever a machine makes
/// is as strong as it can be (Q-128). Its name is the vault entry's, and the
/// credential's `sshd` is given it as.
const ED25519: &str = "ssh_host_ed25519_key";

/// Where Debian's `sshd-keygen` makes it.
const MADE: &str = "/etc/ssh/ssh_host_ed25519_key";

/// Where `sshd` is given it where the machine keeps it: its unit's own
/// credential directory, in memory.
const GIVEN: &str = "/run/credentials/ssh.service/ssh_host_ed25519_key";

/// The table of who is given and who keeps the host key: this module's part
/// of the keyring's.
const TABLE: &str = "/etc/atomos/credentials.d/ssh";

/// What a step says of where its host key is, by whether the machine keeps
/// one: a step's input, so that a machine that starts keeping its key is
/// built again.
fn host_key(config: &Config) -> &'static str {
    if config.runtime_vault_pool().is_some() {
        "kept in the vault"
    } else {
        "made at every boot"
    }
}

/// What separates the accounts in a step's inputs. An account name cannot
/// contain one.
const SEPARATOR: char = ' ';

/// The configuration nobody gets to argue with.
///
/// Each line is a decision from the master prompt rather than a default worth
/// having: keys only, no root, no legacy, nothing forwarded. A field for any of
/// them would be a field for turning it off (§12). Cut to atomos (§12e) as the
/// module's page says, against CIS Debian 13 §5.1, ssh-audit's hardened
/// Debian 13 policy and the BSI's TR-02102-4: where a line follows one of them
/// it says which.
const DECIDED: &[(&str, &str)] = &[
    // Keys, and only keys. `AuthenticationMethods` is the one that means it:
    // the others each close a door that PAM could otherwise open.
    ("PubkeyAuthentication", "yes"),
    ("AuthenticationMethods", "publickey"),
    ("PasswordAuthentication", "no"),
    ("KbdInteractiveAuthentication", "no"),
    ("PermitEmptyPasswords", "no"),
    // The doors other than keys, shut by name rather than by default: a
    // Kerberos ticket, a trusted host, a `.rhosts` file (CIS 5.1.9 to 5.1.11).
    ("GSSAPIAuthentication", "no"),
    ("HostbasedAuthentication", "no"),
    ("IgnoreRhosts", "yes"),
    // PAM's account and session halves still run for a key's login -- an
    // expired account stays out (CIS 5.1.23); `AuthenticationMethods` keeps
    // its authentication half closed.
    ("UsePAM", "yes"),
    // An RSA key shorter than the BSI's 3000 bits is refused: the check step
    // refuses it first, with the line it is on.
    ("RequiredRSASize", "3072"),
    // The one file the keys are in, which `users` writes: OpenSSH's own
    // default reads a second, `authorized_keys2`, which nothing here writes
    // and a copy could -- keys nobody declared, past every check on them.
    ("AuthorizedKeysFile", ".ssh/authorized_keys"),
    // Nothing is carried through this connection but the session itself. A
    // forwarded port is a way into a network for something that was only
    // allowed a shell.
    ("DisableForwarding", "yes"),
    ("AllowTcpForwarding", "no"),
    ("AllowAgentForwarding", "no"),
    ("AllowStreamLocalForwarding", "no"),
    ("GatewayPorts", "no"),
    ("PermitTunnel", "no"),
    ("X11Forwarding", "no"),
    // The environment a client brings is the client's, and a system that reads
    // it is a system somebody else configures.
    ("PermitUserEnvironment", "no"),
    // Written out rather than left to the distribution, because "whatever
    // this build of OpenSSH defaults to" is not a thing anybody can check.
    //
    // Key exchange that a quantum computer cannot read back later: ML-KEM and
    // NTRU Prime, each in a hybrid with X25519 -- ssh-audit's hardened Debian
    // 13 policy, CIS 5.1.13. Every OpenSSH since 8.5 (2021) has the second.
    ("KexAlgorithms", SSH_KEX),
    // AES in GCM, which carries its own MAC and which every processor atomos
    // runs on does in hardware: the BSI's two, and not ChaCha20-Poly1305, which
    // CIS 5.1.6 takes away for a client too old to have the strict key
    // exchange that answers the Terrapin attack.
    ("Ciphers", SSH_CIPHERS),
    // Never used beside an AEAD cipher; the BSI's, encrypt-then-MAC, for a
    // client that would otherwise find none.
    ("MACs", SSH_MACS),
    // The one host key there is (Q-128).
    (
        "HostKeyAlgorithms",
        "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com",
    ),
    // New session keys after a gibibyte or an hour, whichever comes first
    // (BSI TR-02102-4, 3.3.1).
    ("RekeyLimit", "1G 1h"),
    // No compression: zlib in the server is more code a client can feed, and
    // on the networks a server sits on it costs more processor time than it
    // saves; ssh-audit warns of it.
    ("Compression", "no"),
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
    // Ten connections that have not logged in, then one in three refused,
    // then all of them from sixty (CIS 5.1.19) -- and an address that keeps
    // failing is refused for a while, which OpenSSH does by default and is
    // said here so that it is checked (`PerSourcePenalties`, since 9.8).
    ("MaxStartups", "10:30:60"),
    ("PerSourcePenalties", "yes"),
    // Which key logged in, by its fingerprint, in the journal (CIS 5.1.15):
    // what an account that holds several keys was used with.
    ("LogLevel", "VERBOSE"),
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
            .map(|granted| granted.user.value.as_str())
            .collect();

        // Two steps: the server, which is the same for every configuration
        // that has one, and who may log in, which is what an operator edits --
        // a step of its own the plan can put last, so that letting somebody
        // else in does not install the server again (Q-106).
        Ok(vec![
            apt::installing(
                Step::new(ID, "Install OpenSSH server", crate::limits::INSTALLS),
                [PACKAGE],
            )
            .with("host_key", host_key(config))
            .declared("ssh.users", Some(at(&ssh.users))),
            Step::new(
                ID,
                format!("Allow SSH login: {}", allowed.join(", ")),
                crate::limits::WRITES,
            )
            .reads_nothing()
            .writes(Place::path(CONFIGURATION))
            .with("users", allowed.join(&SEPARATOR.to_string()))
            .with("host_key", host_key(config))
            .declared("ssh.users", Some(at(&ssh.users))),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        // The step that names who may log in writes that; the other installs
        // the server.
        let kept = step.inputs.get("host_key").map(String::as_str) == Some("kept in the vault");
        let Some(allowed) = step.inputs.get("users") else {
            return install_the_server(build, kept);
        };

        let mut contents = String::with_capacity(DECIDED.len() * 48);
        for (keyword, value) in DECIDED {
            let _ = writeln!(contents, "{keyword} {value}");
        }
        // Root only where `ssh.users` names it, and then by key alone
        // (Q-178): `AuthenticationMethods publickey` says so of everybody,
        // and this of root by name. Where it is not named, not at all -- and
        // there is no key on root's account to log in with either, both said
        // rather than one relied on.
        let root = allowed.split(SEPARATOR).any(|name| name == ROOT);
        let _ = writeln!(
            contents,
            "PermitRootLogin {}",
            if root { "prohibit-password" } else { "no" }
        );
        contents.push_str(
            "\n# Who may log in. Every account that is not named here is refused, whatever\n\
             # keys it has: access is declared, never inherited from a file on an account.\n",
        );
        for account in allowed.split(SEPARATOR).filter(|name| !name.is_empty()) {
            let _ = writeln!(contents, "AllowUsers {account}");
        }
        let _ = writeln!(
            contents,
            "\n# The host key: Ed25519 alone (Q-128). {}\nHostKey {}",
            if kept {
                "Kept in the vault since the first\n# boot, and given to sshd as a credential."
            } else {
                "This machine keeps nothing, so\n# it is made anew at every boot."
            },
            if kept { GIVEN } else { MADE }
        );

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

/// The account every image has, which logs in only where `ssh.users` names
/// it (Q-178).
const ROOT: &str = "root";

/// The server, its host keys taken out again, and the unit that makes a
/// machine's own key -- Ed25519 alone -- on its first boot, confined; and where
/// the machine keeps it (Q-128), the same unit handing it to the keyring, and
/// `sshd` given it from there.
fn install_the_server(build: &mut Build<'_>, kept: bool) -> Result<(), Error> {
    apt::install(
        build,
        &Request {
            packages: vec![PACKAGE.to_owned()],
        },
    )?;
    take_away_what_the_package_brought(build.image)?;
    make_the_key(build.image, kept)?;
    systemd::enable(build.image, KEYGEN, UNIT)?;
    if kept {
        give_the_kept_key(build.image)?;
    }
    systemd::enable(build.image, UNIT, "multi-user.target")
}

/// Debian's unit that makes the host key, as this image runs it: on a boot
/// that has none -- where the machine keeps it, one whose vault holds none --
/// Ed25519 alone, saying whether the key lasts, handing it over where it does,
/// and under the baseline.
fn make_the_key(image: &mut Rootfs, kept: bool) -> Result<(), Error> {
    use atomos_config::schema::vault::{KEPT, PROGRAM};
    let held = format!("!{KEPT}/{ED25519}");
    let mut asked = vec![
        // The packaged unit's two others, asked again.
        ("ConditionPathIsReadWrite", "/etc/ssh"),
        ("ConditionPathIsSymbolicLink", "!/etc/ssh"),
        ("ConditionPathExists", "!/etc/ssh/ssh_host_ed25519_key"),
    ];
    if kept {
        // Made once: never while the vault holds one.
        asked.push(("ConditionPathExists", held.as_str()));
    }
    systemd::condition(
        image,
        &Conditions {
            unit: KEYGEN,
            because: &[
                "The packaged unit runs only on a first boot, which is a question",
                "about the machine. The question here is about the keys: this image",
                "ships none, because a host key made while building would be the",
                "same on every machine built from one configuration.",
            ],
            asked: &asked,
        },
    )?;
    let make = [
        "/usr/bin/ssh-keygen",
        "-q",
        "-t",
        "ed25519",
        "-N",
        "",
        "-f",
        MADE,
    ];
    let keep = [PROGRAM, "keep", ED25519, MADE];
    let once_made = [&keep[..]];
    systemd::change(
        image,
        &Changed {
            unit: KEYGEN,
            name: "20-atomos-ed25519",
            because: &[
                "Ed25519 alone (Q-128): whatever a machine makes is as strong as it can",
                "be, and Debian's `ssh-keygen -A` makes RSA and ECDSA keys beside it. What",
                "systemd says when it has made one, on the console and in the journal, is",
                "whether the key outlives this boot (Q-049).",
            ],
            description: Some(if kept {
                "Make this machine's SSH host key, which its vault keeps"
            } else {
                "Make this machine's SSH host key, which lasts until it stops"
            }),
            requires: &[],
            // Asked only once the keyring has said whether the vault holds one,
            // and handed to it once made: kept, and taken from /etc/ssh.
            after: if kept {
                &["atomos-keyring.service"]
            } else {
                &[]
            },
            start: &make,
            then: if kept { &once_made } else { &[] },
            credentials: &[],
            environment: &[],
        },
    )?;
    systemd::harden(
        image,
        &Daemon {
            unit: KEYGEN,
            because: &[
                "sshd-keygen makes this machine's host key on a boot that has none,",
                "as root, in /etc/ssh, and -- where the machine keeps it -- hands it",
                "to the keyring over its socket. Nothing else, and no capability.",
            ],
            families: &["AF_UNIX"],
            capabilities: &[],
            writes: &["/etc/ssh"],
            runtime: None,
            state: None,
            devices: &[],
            system_calls: &[],
            lifted: &[],
        },
    )
}

/// `sshd` given the key the vault keeps: systemd asks the keyring for it
/// whenever `sshd` starts, into `sshd`'s own credential directory, in memory --
/// never back into `/etc/ssh` -- and the keyring's table lets it, and lets the
/// unit that makes the key hand it over.
fn give_the_kept_key(image: &mut Rootfs) -> Result<(), Error> {
    use atomos_config::schema::vault::GIVE;
    systemd::change(
        image,
        &Changed {
            unit: UNIT,
            name: "20-atomos-host-key",
            because: &[
                "The host key is the vault's (Q-128): systemd asks the keyring for it",
                "when sshd starts, into sshd's own credential directory.",
            ],
            description: None,
            requires: &[],
            after: &["atomos-keyring.service", KEYGEN],
            start: &[],
            then: &[],
            credentials: &[(ED25519, GIVE)],
            environment: &[],
        },
    )?;
    let table = format!(
        "# Written by atomos: sshd is given the host key the vault keeps, which the\n\
         # unit that makes it may hand over, once (Q-128).\n\
         give\t{UNIT}\t{ED25519}\t{ED25519}\n\
         keep\t{KEYGEN}\t{ED25519}\n"
    );
    image
        .write(TABLE, table.as_bytes(), 0o600)
        .map_err(|error| Error::tree(ID, "the table of the host key", error))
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
