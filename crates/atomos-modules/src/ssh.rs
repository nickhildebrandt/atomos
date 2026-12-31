// SPDX-License-Identifier: Apache-2.0

//! `ssh` — remote access for the accounts the `ssh` block names.
//!
//! The block is the one way in by SSH: SSH is off unless a project
//! configures it, also at home (the owner, D-20261225-0413-2), so a machine
//! without the block lets nobody in. An administrator's rights make no
//! account here (decision 0096): `sshd` lets in exactly the accounts
//! `ssh.users` names.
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
//!   readable. The package facility takes them out after every install,
//!   whoever asked for the package ([`crate::machine_unique`]), and this
//!   module enables the package's own `sshd-keygen.service` instead, so this
//!   machine makes its own (master prompt section 25).
//!
//!   It makes one: Ed25519. Debian's unit runs `ssh-keygen -A`, every kind
//!   it knows, and what a machine makes is as strong as it can be (Q-128); a
//!   drop-in replaces the command, and `sshd` is told the one key it has.
//!
//! - **Where the key lives.** Not in `sshd`'s memory. `sshd` runs as root
//!   and unconfined -- it starts every session -- so whatever it holds, a
//!   flaw that discloses its memory can give away. The key is held by an
//!   `ssh-agent` of its own, the host key agent ([`SSH_HOST_KEY_AGENT`]): a
//!   user of the moment, with no network, no capability and no device,
//!   answering on one socket under `/run` that only root reaches -- any root
//!   process not confined, `sshd` among them. What this narrows is the
//!   disclosure of `sshd`'s memory, not of files: root reads the agent's
//!   credential directory, and on a machine whose vault keeps no key the
//!   key in `/run/atomos-ssh-host-key` as well (`docs/modules/ssh.md`).
//!   `sshd` is told the public half alone (`HostKey`) and where the agent answers (`HostKeyAgent`,
//!   OpenSSH's own option), and each connection's monitor asks the agent to
//!   sign its key exchange -- before the login and at every new exchange of
//!   keys after. So `ssh.service` is given no credential at all, and the
//!   build's audit has nothing of it to refuse (§12b: a unit of root's given
//!   a credential by the keyring may open no `AF_UNIX` socket).
//!
//!   Where the agent's key comes from is the machine's to say. One with a
//!   pool keeps it ([Q-128](../../../docs/decisions/0033-the-runtime-vault.md)):
//!   the first boot makes it, and the same unit hands it to the keyring once
//!   made -- the keyring keeps it in the device vault, on the pool,
//!   and takes it from where it was made -- and from then on systemd asks the
//!   keyring for it whenever the agent starts, into the agent's own
//!   credential directory, in memory (`LoadCredential=`). The unit that
//!   makes keys asks whether the vault holds one, so it is made once. A
//!   machine whose vault keeps none -- one with no pool -- keeps it sealed
//!   to its TPM, on the ESP it booted from (decision 0065): opened into
//!   `/run/atomos-ssh-host-key` before `sysinit.target` at every boot, or
//!   made there and sealed on a boot whose ESP keeps none, and served only
//!   once sealed -- never over one the ESP keeps, opened or not: a key that
//!   does not open is said and kept (roadmap M4.276) -- and systemd reads it
//!   from there for the agent. One way of signing on every machine, and on
//!   none a host key that changes at every boot -- which would teach its
//!   administrators to accept a changed key, the one warning SSH has against
//!   an impostor. Debian's unit runs under
//!   the baseline every unit of atomos's carries, by a drop-in as well.
//!
//!   That unit asks `ConditionFirstBoot`, which is a question about the
//!   *machine*, and the question here is about the *keys*: this image ships
//!   none, whatever systemd thinks about how often this machine has started.
//!   A drop-in replaces the one condition with the one that is true exactly
//!   when there is nothing to answer with. Found by booting an image whose
//!   `sshd` said `no hostkeys available -- exiting` five times.
//!
//! **SFTP is on**, for the accounts `ssh.users` names
//! ([Q-057](../../../docs/QUESTIONS.md)): `sshd`'s own, `internal-sftp`,
//! which serves a transfer inside `sshd` and never starts a program through
//! the account's shell -- Debian's `Subsystem` ran its `sftp-server` that
//! way, `<shell> -c /usr/lib/openssh/sftp-server`, so a person whose login
//! shell is no shell could not move a file. A transfer over a connection
//! that is already authenticated by key, on a machine whose port the
//! firewall decides, is a person's own access. The main part's `Subsystem`
//! refuses every request, and the persons' `Match` block replaces it --
//! never a `Match` block's alone, which takes `sshd` 10.0p2's every session
//! it matches down where the main part defines none.
//!
//! **Persons sign in with Ed25519 alone**, on a FIDO2 security key or not
//! (Q-087; the owner, 2026-12-24 01:20): `PubkeyAcceptedAlgorithms` names
//! nothing else, and the check step refuses an RSA, ECDSA or DSA key first,
//! at its line, saying how to make a key that signs in.
//!
//! **A connection that has not logged in costs its address, and the room for
//! such connections is bounded** (`MaxStartups 10:30:60`, `LoginGraceTime
//! 20`, the per-source penalties, `LogLevel VERBOSE`). An address whose
//! failed authentications leave more than fifteen seconds of penalty
//! outstanding is refused, whatever key it offers, until the penalty has run
//! out, and every refused and admitted key is in the journal with its
//! fingerprint, its address and its port. What the penalties do not see is a
//! neighbour with many addresses, each holding one silent connection at a
//! time: an address is penalised ten seconds for the grace time its
//! connection used, less than the minimum, and they have run out before its
//! next connection's grace time ends. Measured against Debian's `sshd` on
//! these settings by the oracle
//! `a_neighbour_s_silent_connections_from_many_addresses_make_sshd_refuse_an_administrator`,
//! which holds what each rate below is said to do: three such connections a
//! second -- sixty a grace time, the arithmetic's rate -- leave the
//! neighbour short of the sixty (31 to 41 at once), its early drop refusing
//! about half of the neighbour's own as well, and make `sshd` refuse 16 to
//! 22 of an administrator's 30 new connections; ten a second hold at least
//! nine tenths of them (56 to 60) and thirty all sixty, refusing 21 to 27 of
//! the 30; with `MaxStartups` unchecked none is refused, while the neighbour
//! holds 69 or 70 at once. `sshd` says such a refusal only now and then --
//! ten lines for ninety. No setting here is changed for it: a larger
//! `MaxStartups` gives the neighbour more processes, a shorter grace time
//! takes from an administrator who touches a security key, and neither was
//! measured to hold an administrator's way in. That is held outside `sshd`:
//! the firewall counts new SSH connections by sender, 30 a minute and a
//! burst of 5 an address ([`crate::firewall`]), so that three a second take
//! six addresses and thirty sixty; and an administrator's way in over the
//! project's WireGuard network is no neighbour's to fill.
//!
//! ## Where the settings go
//!
//! `/etc/ssh/sshd_config`, written whole (§12a: a configuration file a
//! fragment cannot take back from is ours to rewrite, and an image is
//! rebuilt rather than upgraded, so no package fights over it): Debian's
//! defines the SFTP subsystem, which may be defined once and which no
//! fragment can take back. Its first line still includes
//! `/etc/ssh/sshd_config.d/` -- Debian's and Fedora's line, which upstream's
//! file has not -- for one reason: it is the claims' breakers' way in, what
//! they say there being read before the policy, and `sshd -T` saying whether
//! what it read is the policy. Nothing atomos ships writes there, `files:`
//! may not, and the finished image's audit holds it empty (the
//! coordinator's ruling of 2026-12-24 on the block rsaout, 3 (b)).
//!
//! `/etc/ssh/ssh_config`, the client's, is written whole too, in every image
//! -- whatever brings OpenSSH's client, a package's dependency among them,
//! finds it there, and the build's `dpkg --force-confold` keeps it -- and
//! claimed wherever the configuration says the client is carried
//! (`atomos_config::expectations::ssh_client_carried`); it includes
//! nothing: Debian's begins with an `Include` of `/etc/ssh/ssh_config.d/`,
//! which upstream's has not, and what atomos's client is told must not hang
//! on a distribution's line. Every server is held to the project's key
//! revocation list, a machine of the project taken by its certificate alone;
//! a server a declared exception over SSH names is asked for the classical
//! exchanges, ciphers and MACs after the profile's; and every other server
//! for the cryptography
//! register's lists (D-20261227-1555-8, D-20261227-2253-12).
//!
//! `/etc/pam.d/sshd`, sshd's PAM stack, written whole as well: Debian's,
//! line for line, but for its read of `/etc/default/locale`, whose place
//! the command line's locale takes.
//!
//! **The port is not configurable.** A non-standard port is obscurity, and the
//! firewall already decides who may reach it — `reachable_from` is a firewall
//! statement and is read by [`crate::firewall`], not here.

use std::fmt::Write as _;

use atomos_config::expectations::{
    SSH_CLIENT_CONFIGURATION, SSH_CLIENT_EXCEPTED, SSH_CLIENT_HASHED, SSH_CLIENT_POLICY,
    SSH_CLIENT_TRANSPORT, SSH_HOST_CERTIFICATE, SSH_HOST_KEY, SSH_HOST_KEY_AGENT,
    SSH_HOST_KEY_AGENT_SOCKET, SSH_HOST_KEY_DIRECTORY, SSH_HOST_KEY_HANDED, SSH_HOST_KEY_KEEP,
    SSH_HOST_KEY_MADE, SSH_HOST_KEY_OPEN, SSH_HOST_KEY_OPENED_SAID, SSH_HOST_KEY_PLACE,
    SSH_HOST_KEY_SEAL, SSH_HOST_KEY_SEALED_NOW, SSH_HOST_KEY_SEALING_ALLOWED, SSH_HOST_KEY_TO_MAKE,
    SSH_KNOWN_HOSTS, SSH_POLICY, SSH_REVOKED_HOSTS, SSH_SERVER_CONFIGURATION, SSH_SFTP,
    SshDirective, ssh_client_excepted, ssh_client_outside, ssh_client_project,
};
use atomos_config::layers::Layer;
use atomos_config::openings::SSH_PORT;
use atomos_config::schema::{Config, KEYGEN, at, command_line_session};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    AddressFamily, Device, Kind, Limits, Network, Output, ProgramManifest, Recovery, Restart, Root,
    Stopped, User, Variable,
};

use crate::apt::{self, Request};
use crate::systemd::{self, Changed, Conditions, Daemon, DaemonUser, Service, Stage};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("ssh");

/// What answers.
const PACKAGE: &str = "openssh-server";

/// The unit that comes with the package.
const UNIT: &str = atomos_config::schema::SSH_UNIT;

/// The server as a check of the boot's assessment (Q-383): the
/// administrators' way in. It listens on every address, there yet or not,
/// and its host key is made, opened from the TPM or handed by the units
/// this module orders before it: so it needs nothing before it that those
/// do not.
const CHECKED: systemd::BootCheck<'static> = systemd::BootCheck {
    unit: UNIT,
    prerequisites: &[],
    passed: None,
};

/// sshd's PAM stack: the service's name is sshd's own, compiled in.
const STACK: &str = "/etc/pam.d/sshd";

/// The directory `sshd_config` includes first -- Debian's and Fedora's
/// line, which upstream's file has not -- which nothing atomos ships writes
/// and the finished image's audit holds empty: where a claim's breaker says
/// what `sshd` reads before the policy, and the line's one reason.
const INCLUDED: &str = "/etc/ssh/sshd_config.d/*.conf";

/// The one host key a machine has: Ed25519 alone, as whatever a machine makes
/// is as strong as it can be (Q-128). Its name is the vault entry's, and the
/// credential's the host key agent is given it as.
const ED25519: &str = "ssh_host_ed25519_key";

/// How many files the host key agent may hold open: one for each connection
/// `sshd` serves, whose monitor keeps its connection to the agent for its
/// whole life -- systemd's own 1024 would leave the thousandth unsigned.
const AGENT_FILES: u32 = 65_536;

/// The waits before each start of the host key agent, which is started
/// again whatever ended it and never given up ([`Restart::Persisting`]):
/// `sshd` signs nothing without it, and a machine without the agent is
/// reached by nobody -- no console logs in (D-20261226-1715), so a start
/// limit that gave it up would leave the machine unreachable until it
/// starts again. One second first, growing in five steps to half a
/// minute, so that an agent that ends at every start does not take the
/// processor, and one whose start hung for a while is back soon after.
const AGENT_RECOVERY: Recovery = Recovery {
    first: "1s",
    steps: 5,
    last: "30s",
};

/// Where `sshd-keygen` makes it, as this image runs it, and the key the TPM
/// keeps is opened to: under `/run`, never in `/etc/ssh` (STD-STRUCT-27).
const MADE: &str = SSH_HOST_KEY_MADE;

/// How the host key is made where this image makes it: Ed25519 alone, with
/// no passphrase, at [`MADE`].
const MAKE: [&str; 8] = [
    "/usr/bin/ssh-keygen",
    "-q",
    "-t",
    "ed25519",
    "-N",
    "",
    "-f",
    MADE,
];

/// The table of who is given and who keeps the host key: this module's part
/// of the keyring's.
fn key_table() -> String {
    format!("{}/ssh", atomos_vault::CREDENTIAL_TABLES)
}

/// Where a host key opened from the TPM is written before it is put in
/// place, so that a key half written is never taken for one: beside where
/// it is made.
fn opened() -> String {
    format!("{MADE}.opened")
}

/// The unit that makes the sealed key's directory ([`directory_of_the_sealed_key`]).
const SSH_HOST_KEY_DIRECTORY_UNIT: &str = "atomos-ssh-host-key-directory";

/// Where `atomos-init` hands systemd the image's signed PCR policy
/// (decision 0065): the public key a secret is sealed to, and the
/// signature that opens it.
const POLICY_KEY: &str = "/run/systemd/tpm2-pcr-public-key.pem";

/// The signature of PCR 11 as the image leaves it, which opens what is
/// sealed to [`POLICY_KEY`].
const POLICY_SIGNATURE: &str = "/run/systemd/tpm2-pcr-signature.json";

/// How long opening or sealing the host key may take: one TPM operation
/// each, which a TPM does in well under a second.
const SEALING_LIMIT: &str = "1min";

/// The server step: it installs the server, and, where the machine's vault
/// keeps no host key, reaches the TPM systemd seals it to
/// ([`systemd::using_the_tpm`]).
fn server_step(config: &Config) -> Step {
    let step = apt::installing(
        Step::new(ID, "Install OpenSSH server", crate::limits::INSTALLS),
        [PACKAGE],
    );
    if config.device_vault_pool().is_none() {
        systemd::using_the_tpm(step)
    } else {
        step
    }
}

/// What a step says of where its host key comes from, by whether the
/// machine keeps it in its vault: the server step's input, so that a machine
/// that starts keeping its key there is built again.
fn host_key(config: &Config) -> &'static str {
    if config.device_vault_pool().is_some() {
        "kept in the vault"
    } else {
        "sealed to the TPM"
    }
}

/// What separates the accounts in a step's inputs. An account name cannot
/// contain one.
const SEPARATOR: char = ' ';

/// The module.
#[derive(Debug)]
pub struct Ssh;

impl Module for Ssh {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    /// openssh-server's server and the unit that makes its host key, which this
    /// module enables itself.
    fn package_units(&self) -> &'static [&'static str] {
        &[UNIT, KEYGEN]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Ssh {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(ssh) = &config.ssh else {
            // SSH is off, which is the default and needs no server's step.
            // Nothing installs the package for it and nothing opens the
            // port -- and where something else brings the package, its own
            // server's settings are closed all the same. The client's are
            // written in every image.
            return Ok(brought_without_a_block(config)
                .map(|by| {
                    Step::new(
                        ID,
                        "Close OpenSSH's own server, which nothing starts: an `ssh` block runs it",
                        crate::limits::WRITES,
                    )
                    .reads_nothing()
                    .writes(Place::path(SSH_SERVER_CONFIGURATION))
                    .with(CLOSED, by)
                })
                .into_iter()
                .chain([client(config)])
                .collect());
        };

        let allowed: Vec<&str> = ssh
            .users
            .value
            .iter()
            .map(|granted| granted.user.value.as_str())
            .collect();

        let certificate = config.ssh_hosts.certificate.as_deref();

        // Two steps: the server, which is the same for every configuration
        // that has one, and who may log in, which is what an operator edits --
        // a step of its own the plan can put last, so that letting somebody
        // else in does not install the server again (Q-106). A third where
        // the project has an SSH host authority: the trust in it.
        let server = systemd::Failed::carried(server_step(config), config)
            .with("host_key", host_key(config))
            .declared("ssh.users", Some(at(&ssh.users)));
        // The key sealed to the TPM brings decision 0065's barrier, whose
        // failure halts the machine: with where that says why.
        let server = if config.seals_its_host_key() {
            systemd::Halted::carried(server, config)
        } else {
            server
        };
        let mut steps = vec![
            server,
            Step::new(
                ID,
                format!("Allow SSH login: {}", allowed.join(", ")),
                crate::limits::WRITES,
            )
            .reads_nothing()
            .writes(Place::path(SSH_SERVER_CONFIGURATION))
            .with("users", allowed.join(&SEPARATOR.to_string()))
            .with(CERTIFICATE, certificate.unwrap_or_default())
            .declared("ssh.users", Some(at(&ssh.users))),
        ];
        if certificate.is_some() {
            let last = steps.len() - 1;
            steps[last] = steps[last]
                .clone()
                .writes(Place::path(SSH_HOST_CERTIFICATE));
        }
        if let Some(authority) = &config.ssh_hosts.authority {
            steps.push(trusting(config, authority, &ssh.users));
        }
        steps.push(client(config));
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        // The step that names who may log in writes that; the trust step
        // the authority's files; the client's step the client's
        // configuration; the other installs the server.
        if let Some(authority) = step.inputs.get(AUTHORITY) {
            return trust(build, step, authority);
        }
        if let Some(patterns) = step.inputs.get(CLIENT) {
            let excepted: Vec<&str> = step
                .inputs
                .get(EXCEPTED)
                .map_or("", String::as_str)
                .lines()
                .collect();
            let revoking = step
                .inputs
                .get(REVOKING)
                .is_some_and(|list| !list.is_empty());
            return systemfile::install(
                build.image,
                &SystemFile {
                    path: SSH_CLIENT_CONFIGURATION.to_owned(),
                    contents: client_configuration(revoking, patterns, &excepted),
                    because: "OpenSSH's client, written whole (decision 0268, \
                              D-20261227-1555-8, D-20261227-2253-12)"
                        .to_owned(),
                },
            );
        }
        if step.inputs.contains_key(CLOSED) {
            return systemfile::install(
                build.image,
                &SystemFile {
                    path: SSH_SERVER_CONFIGURATION.to_owned(),
                    contents: CLOSED_CONFIGURATION.to_owned(),
                    because: "OpenSSH's own server, which nothing starts, written whole".to_owned(),
                },
            );
        }
        if !step.inputs.contains_key("users") {
            let kept = step.inputs.get("host_key").map(String::as_str) == Some("kept in the vault");
            return install_the_server(build, step, kept);
        }

        let allowed: Vec<&str> = step
            .inputs
            .get("users")
            .map_or("", String::as_str)
            .split(SEPARATOR)
            .filter(|name| !name.is_empty())
            .collect();
        let certificate = step
            .inputs
            .get(CERTIFICATE)
            .map(String::as_str)
            .filter(|certificate| !certificate.is_empty());
        if let Some(certificate) = certificate {
            build
                .image
                .write(
                    SSH_HOST_CERTIFICATE,
                    format!("{certificate}\n").as_bytes(),
                    0o644,
                )
                .map_err(|error| Error::tree(ID, "the host certificate", error))?;
        }
        systemfile::install(
            build.image,
            &SystemFile {
                path: SSH_SERVER_CONFIGURATION.to_owned(),
                contents: configuration(&allowed, certificate.is_some()),
                because: "ssh.users, and the configuration from master prompt section 20, \
                          written whole"
                    .to_owned(),
            },
        )
    }
}

/// The whole of `sshd`'s configuration: [`INCLUDED`] first, then the
/// policy, then who may log in -- the accounts `allowed` -- with the one
/// host key, and its certificate where the machine is `certified`; last, as a `Match` block ends only at the next or at the
/// file's end, SFTP for the accounts allowed alone.
fn configuration(allowed: &[&str], certified: bool) -> String {
    let mut contents = String::with_capacity(SSH_POLICY.len() * 48);
    let _ = writeln!(
        contents,
        "# What is in /etc/ssh/sshd_config.d is read first: the claims' breakers alone\n\
         # write there, the build refuses an image with a file there, and sshd -T says\n\
         # whether what it read is the policy.\nInclude {INCLUDED}\n"
    );
    for SshDirective { keyword, value, .. } in SSH_POLICY {
        let _ = writeln!(contents, "{keyword} {value}");
    }
    // The port, said rather than left to sshd's default: the one the
    // firewall opens and `ssh:policy` reads back.
    let _ = writeln!(contents, "Port {SSH_PORT}");
    // Root only where `ssh.users` names it, and then by key alone (Q-178):
    // `AuthenticationMethods publickey` says so of everybody, and this of
    // root by name. Where it is not named, not at all -- and there is no key
    // on root's account to log in with either, both said rather than one
    // relied on.
    let root = allowed.contains(&ROOT);
    let _ = writeln!(
        contents,
        "PermitRootLogin {}",
        if root { "prohibit-password" } else { "no" }
    );
    // PAM's session half prints the message of the day (`pam_motd`, in
    // Debian's stack for sshd), as Debian's file said: once, not twice.
    contents.push_str("PrintMotd no\n");
    contents.push_str(
        "\n# Who may log in. Every account that is not named here is refused, whatever\n\
         # keys it has: access is declared, never inherited from a file on an account.\n",
    );
    for account in allowed {
        let _ = writeln!(contents, "AllowUsers {account}");
    }
    let _ = writeln!(
        contents,
        "\n# The host key: Ed25519 alone (Q-128), held by an agent of its own. sshd\n\
         # is told its public half, beside this name, and asks the agent to sign:\n\
         # it never holds the private half.\nHostKey {SSH_HOST_KEY}\nHostKeyAgent \
         {SSH_HOST_KEY_AGENT_SOCKET}"
    );
    if certified {
        let _ = writeln!(
            contents,
            "\n# The project's SSH host authority's certificate of that key, for this\n\
             # machine's names (decision 0268): what a client trusts in place of the key.\n\
             HostCertificate {SSH_HOST_CERTIFICATE}"
        );
    }
    let _ = writeln!(
        contents,
        "\n# SFTP, sshd's own, whole for the accounts allowed above alone: a transfer\n\
         # runs inside sshd, never a program through the account's shell, and\n\
         # every other request is refused. A Match block ends at the next, or at\n\
         # the end of the file.\nMatch User {}\n    Subsystem {SSH_SFTP}",
        allowed.join(",")
    );
    contents
}

/// The input of the step that closes OpenSSH's own server where no `ssh`
/// block is and something else brings the package: what brings it.
const CLOSED: &str = "closed";

/// What brings OpenSSH's server into an image of `config` that has no
/// `ssh` block, where something does: the backup's endpoint, which runs
/// `sshd` on settings of its own, or the configuration's `packages`. A
/// package that only depends on it is not seen here: its server is never
/// started all the same -- the image's preset disables every unit no module
/// runs (Q-398, `systemd::presets`) -- and Debian's file is left where only
/// a start by hand would read it. The client's file is written in every
/// image ([`client`]), so no such package leaves Debian's.
fn brought_without_a_block(config: &Config) -> Option<&'static str> {
    if config.backup_carried().is_some() {
        Some("the backup's endpoint")
    } else if config
        .packages
        .iter()
        .any(|package| package.value == PACKAGE)
    {
        Some("packages")
    } else {
        None
    }
}

/// OpenSSH's own server's settings where nothing starts it -- no `ssh`
/// block, and the package brought all the same: Debian's file, an SFTP
/// subsystem started through the account's shell among it, is not left
/// where a start by hand would read it.
const CLOSED_CONFIGURATION: &str = "# No ssh block: this server is never started, and would let \
                                    nobody in.\nDenyUsers *\n";

/// The input the login step carries the machine's host certificate in,
/// empty where it has none (decision 0268).
const CERTIFICATE: &str = "certificate";

/// The input the trust step carries the authority's public half in.
const AUTHORITY: &str = "authority";

/// The input the trust step carries the public half of the authority a
/// rotation replaced in, while its transition lasts; empty where none.
const PREVIOUS: &str = "previous";

/// The step that has the machine trust the project's SSH host authority
/// (decision 0268): for the project's names -- and the authority a rotation
/// replaced beside it while the rotation's transition lasts -- every key
/// revoked refused.
fn trusting(
    config: &Config,
    authority: &atomos_vault::administrator::PublicKey,
    users: &atomos_yaml::Spanned<Vec<atomos_config::schema::SshUser>>,
) -> Step {
    let hosts = &config.ssh_hosts;
    let revoked: Vec<String> = hosts.revoked.iter().map(ToString::to_string).collect();
    Step::new(
        ID,
        format!("Trust the SSH host authority {}", authority.fingerprint()),
        crate::limits::WRITES,
    )
    .reads_nothing()
    .writes(Place::path(SSH_KNOWN_HOSTS))
    .writes(Place::path(SSH_REVOKED_HOSTS))
    .with(AUTHORITY, authority.to_string())
    .with(
        PREVIOUS,
        hosts
            .previous_authority
            .as_ref()
            .map_or_else(String::new, ToString::to_string),
    )
    .with("patterns", hosts.patterns.join(","))
    .with("revoked", revoked.join("\n"))
    .declared("ssh.users", Some(at(users)))
}

/// A revocation list the vault could not write, as this module says it.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the conversion `map_err` hands the refusal it converts"
)]
fn unwritten(error: atomos_vault::ssh::Error) -> Error {
    Error::Unsupported {
        module: ID,
        problem: format!(
            "the revocation list cannot be written: {}",
            atomos_error::said(&error)
        ),
    }
}

/// The machine's SSH client told to trust the project's authority `key` for
/// the names `step` carries, and to refuse every key it carries as revoked:
/// OpenSSH's global `known_hosts` and the key revocation list, which the
/// client's configuration names ([`client_configuration`]).
fn trust(build: &mut Build<'_>, step: &Step, key: &str) -> Result<(), Error> {
    let patterns = step.inputs.get("patterns").map_or("", String::as_str);
    let revoked: Vec<atomos_vault::administrator::PublicKey> = step
        .inputs
        .get("revoked")
        .map_or("", String::as_str)
        .lines()
        .filter_map(|line| atomos_vault::ssh::host_key(line).ok())
        .collect();
    let list = atomos_vault::ssh::revocation_list(&revoked, "the project's SSH host keys revoked")
        .map_err(unwritten)?;
    build
        .image
        .write(SSH_REVOKED_HOSTS, &list, 0o644)
        .map_err(|error| Error::tree(ID, "the revocation list", error))?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: SSH_KNOWN_HOSTS.to_owned(),
            contents: trusted(patterns, key, step.inputs.get(PREVIOUS)),
            because: "the project's SSH host authority (decision 0268)".to_owned(),
        },
    )
}

/// `ssh_known_hosts`' lines: the authority `key` trusted for `patterns`,
/// and the one a rotation replaced, `previous`, where its transition lasts.
fn trusted(patterns: &str, key: &str, previous: Option<&String>) -> String {
    let trusting = format!("@cert-authority {patterns} {key}\n");
    match previous.filter(|previous| !previous.is_empty()) {
        Some(previous) => format!("{trusting}@cert-authority {patterns} {previous}\n"),
        None => trusting,
    }
}

/// The input that marks the step writing the client's configuration, and
/// carries `known_hosts`' comma-separated patterns of the project's
/// machines where the machine trusts its authority -- empty where not.
const CLIENT: &str = "client";

/// The input the client's step carries the servers a declared exception
/// over SSH names in, one a line ([`ssh_client_excepted`]).
const EXCEPTED: &str = "excepted";

/// The input the client's step carries the revocation list in, where the
/// machine trusts the project's authority -- whose step writes the list
/// ([`trust`]) -- and nothing where not.
const REVOKING: &str = "revoking";

/// The step that writes OpenSSH's client's configuration whole, in every
/// image -- harmless where no client is, and read by one a package brings
/// by its dependencies alone: where the machine trusts the project's
/// authority, every host key held to its revocation list and the project's
/// machines by its patterns ([`ssh_client_project`]) -- a project of
/// classes alone has none -- and every server a declared exception over
/// SSH names that the patterns do not take ([`ssh_client_excepted`]).
fn client(config: &Config) -> Step {
    let trusting = config.ssh.is_some() && config.ssh_hosts.authority.is_some();
    let revoking = if trusting { SSH_REVOKED_HOSTS } else { "" };
    Step::new(
        ID,
        "Write OpenSSH's client configuration whole",
        crate::limits::WRITES,
    )
    .reads_nothing()
    .writes(Place::path(SSH_CLIENT_CONFIGURATION))
    .with(CLIENT, ssh_client_project(config).unwrap_or_default())
    .with(REVOKING, revoking)
    .with(EXCEPTED, ssh_client_excepted(config).join("\n"))
}

/// The whole of OpenSSH's client's configuration, in the order a setting's
/// first value is the one the client keeps. Before any `Host` block, what
/// holds for every server: the names it learns hashed, and -- where the
/// machine trusts the project's authority, `revoking` -- every host key held
/// to the revocation list. Then a machine of the project, `patterns` its
/// names, comma-separated, where it has any: taken as [`SSH_CLIENT_POLICY`]
/// says -- by its certificate alone, and Ed25519 alone -- and asked for the
/// cryptography register's key exchange, cipher and MAC alone
/// ([`SSH_CLIENT_TRANSPORT`]): first, so that an exception never names one
/// of its own. Then each server of `excepted`, the classical exchanges,
/// ciphers and MACs after the register's ([`SSH_CLIENT_EXCEPTED`]). Last,
/// `Host *`, every other server ([`ssh_client_outside`]).
fn client_configuration(revoking: bool, patterns: &str, excepted: &[&str]) -> String {
    let (hashed, yes) = SSH_CLIENT_HASHED;
    let mut out = format!(
        "# A disclosed home lists no server its person reaches: what known_hosts\n\
         # learns is a hash of each name.\n{hashed} {yes}\n"
    );
    if revoking {
        let _ = writeln!(
            out,
            "\n# Every host key the project revoked is refused, whoever asks for it.\n\
             RevokedHostKeys {SSH_REVOKED_HOSTS}"
        );
    }
    if !patterns.is_empty() {
        let _ = writeln!(
            out,
            "\n# The project's machines, by their certificates alone and the register's lists.\n\
             Host {}",
            patterns.replace(',', " ")
        );
        for (keyword, value) in SSH_CLIENT_POLICY.iter().chain(SSH_CLIENT_TRANSPORT) {
            let _ = writeln!(out, "    {keyword} {value}");
        }
    }
    for host in excepted {
        let _ = writeln!(
            out,
            "\n# A declared exception over SSH, acknowledged: {host} has no post-quantum\n\
             # exchange.\nHost {host}"
        );
        for (keyword, value) in SSH_CLIENT_EXCEPTED {
            let _ = writeln!(out, "    {keyword} {value}");
        }
    }
    out.push_str(
        "\n# Every other server: the register's lists, a classical exchange never.\nHost *\n",
    );
    for (keyword, value) in ssh_client_outside() {
        let _ = writeln!(out, "    {keyword} {value}");
    }
    out
}

/// The account every image has, which logs in only where `ssh.users` names
/// it (Q-178).
const ROOT: &str = "root";

/// The server -- its host keys, which its script made in the sandbox, taken
/// out by the package facility -- the unit that makes a machine's own key --
/// Ed25519 alone -- on its first boot, confined, and the agent that holds it
/// for `sshd`; where the machine's vault keeps it (Q-128), the same unit
/// handing it to the keyring, and the agent given it from there; where it
/// does not, the key sealed to the TPM and opened from it (decision 0065).
fn install_the_server(build: &mut Build<'_>, step: &Step, kept: bool) -> Result<(), Error> {
    apt::install(build, &Request::declared(step)?)?;
    let stack = SystemFile {
        path: STACK.to_owned(),
        contents: sshd_stack(),
        because: "Debian's, its sessions speaking the command line's locale (decision 0413 point \
                  6), written whole"
            .to_owned(),
    };
    debians_stack(build.image, &stack)?;
    systemfile::install(build.image, &stack)?;
    make_the_key(build.image, kept)?;
    systemd::presets::enable(
        build.image,
        ID,
        KEYGEN,
        "the machine's own host key is made at its first start, before the server starts",
    )?;
    hold_the_key(build.image, kept)?;
    if kept {
        keep_the_key(build.image)?;
    } else {
        seal_the_key(build.image, step)?;
    }
    systemd::presets::enable(
        build.image,
        ID,
        UNIT,
        "an administrator reaches the machine over the network through it, at every start",
    )?;
    // The agent's way in, which stands in the base (decision 0152).
    systemd::place(build.image, UNIT, Layer::Agent)?;
    weighed_as_any(build.image)?;
    // The way its administrators reach the machine: a version without it is
    // one nobody mends from afar (Q-383).
    systemd::boot_check(build.image, ID, &CHECKED, systemd::Failed::declared(step)?)
}

/// sshd's PAM stack as Debian's openssh-server 1:10.0p1-7+deb13u4 installs
/// it at [`STACK`], byte for byte: the text atomos's stack is made from, and
/// the one the build requires the package's to be ([`debians_stack`]).
const DEBIANS_STACK: &str = "# PAM configuration for the Secure Shell service

# Standard Un*x authentication.
@include common-auth

# Disallow non-root logins when /etc/nologin exists.
account    required     pam_nologin.so

# Uncomment and edit /etc/security/access.conf if you need to set complex
# access limits that are hard to express in sshd_config.
# account  required     pam_access.so

# Standard Un*x authorization.
@include common-account

# SELinux needs to be the first session rule.  This ensures that any
# lingering context has been cleared.  Without this it is possible that a
# module could execute code in the wrong domain.
session [success=ok ignore=ignore module_unknown=ignore default=bad]        pam_selinux.so close

# Set the loginuid process attribute.
session    required     pam_loginuid.so

# Create a new session keyring.
session    optional     pam_keyinit.so force revoke

# Standard Un*x session setup and teardown.
@include common-session

# Print the message of the day upon successful login.
# This includes a dynamically generated part from /run/motd.dynamic
# and a static (admin-editable) part from /etc/motd.
session    optional     pam_motd.so  motd=/run/motd.dynamic
session    optional     pam_motd.so noupdate

# Print the status of the user's mailbox upon successful login.
session    optional     pam_mail.so standard noenv # [1]

# Set up user limits from /etc/security/limits.conf.
session    required     pam_limits.so

# Read environment variables from /etc/environment and
# /etc/security/pam_env.conf.
session    required     pam_env.so # [1]
# In Debian 4.0 (etch), locale-related environment variables were moved to
# /etc/default/locale, so read that as well.
session    required     pam_env.so envfile=/etc/default/locale

# SELinux needs to intervene at login time to ensure that the process starts
# in the proper default security context.  Only sessions which are intended
# to run in the user's context should be run after this.
session [success=ok ignore=ignore module_unknown=ignore default=bad]        pam_selinux.so open

# Standard Un*x password updating.
@include common-password
";

/// Debian's read of the machine's locale in [`DEBIANS_STACK`], with the two
/// lines that say why: the one part of Debian's stack atomos's takes out.
const DEBIANS_LOCALE_READ: &str =
    "# In Debian 4.0 (etch), locale-related environment variables were moved to
# /etc/default/locale, so read that as well.
session    required     pam_env.so envfile=/etc/default/locale
";

/// Where a package would ship sshd's stack for PAM to prefer over nothing
/// in `/etc`: a stack there is one atomos's in [`STACK`] would hide unseen.
const VENDOR_STACK: &str = "/usr/lib/pam.d/sshd";

/// Refuses the build unless the package left sshd's stack as Debian's that
/// atomos's is made from, or left none: atomos writes its own whole, so a
/// line a Debian update adds or changes would otherwise be dropped unseen,
/// and a stack moved to [`VENDOR_STACK`] hidden. Where the package left none
/// at either place, atomos's hides nothing. A stack that is already `ours`
/// as [`systemfile::install`] writes it, its header included, is no
/// package's: an image whose openssh-server was installed with atomos's
/// stack in place keeps it, dpkg keeping a changed conffile, and the step
/// writes the same again -- the allowance the locale module gives `run0`'s.
fn debians_stack(image: &Rootfs, ours: &SystemFile) -> Result<(), Error> {
    let ours = systemfile::headed(ours);
    let changed = if image.exists(VENDOR_STACK) {
        Some(VENDOR_STACK)
    } else {
        image
            .read(STACK)
            .is_some_and(|packaged| {
                packaged != DEBIANS_STACK.as_bytes() && packaged != ours.as_bytes()
            })
            .then_some(STACK)
    };
    match changed {
        None => Ok(()),
        Some(packaged) => Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the package's sshd stack, {packaged}, is not Debian's of openssh-server \
                 1:10.0p1-7+deb13u4, which atomos's {STACK} is made from by taking out its \
                 read of /etc/default/locale and putting the command line's locale in its \
                 place (decision 0413 point 6): read the package's new stack and make \
                 atomos's from it"
            ),
        }),
    }
}

/// sshd's PAM stack: Debian's ([`DEBIANS_STACK`]), line for line, but for
/// its read of the machine's locale, [`DEBIANS_LOCALE_READ`], whose place
/// takes the command line's locale (decision 0413 point 6): after
/// `pam_systemd`, which Debian's sessions hold and which sets `LANG` from a
/// person's record, and after Debian's `pam_env` of `/etc/environment`, the
/// last line that writes the session's environment -- `pam_selinux`'s after
/// it writes none, and the session's environment is PAM's then, as sshd
/// gives no `SetEnv`, accepts none of the client's and reads no file of the
/// account's ([`SSH_POLICY`]). Debian's read of `/etc/default/locale` set
/// only the machine's locale, which the line after it took back: it served
/// nothing once the line was there, and the line stays the last writer of
/// each.
fn sshd_stack() -> String {
    DEBIANS_STACK.replacen(
        DEBIANS_LOCALE_READ,
        &format!(
            "# The command line's locale (decision 0413 point 6), the last writer of the\n\
             # session's environment.\n{}\n",
            command_line_session()
        ),
        1,
    )
}

/// Debian's unit that makes the host key, as this image runs it: on a boot
/// that has none -- one whose vault holds none, or, where the TPM keeps it,
/// one at which PID 1 found no sealed key on the ESP and the installation's
/// mark: the installation's first start, never one whose sealed key did not
/// open, was refused or is gone (roadmap M4.278, M4.276) -- Ed25519 alone, saying what keeps the key, handing it to the
/// vault where that does, and under the baseline.
fn make_the_key(image: &mut Rootfs, kept: bool) -> Result<(), Error> {
    use atomos_config::schema::vault::{KEEP, KEPT, PROGRAM};
    let held = format!("!{KEPT}/{ED25519}");
    let (setup, outside) = systemd::outside_setup();
    let absent = format!("!{MADE}");
    // The one key, where this image makes it: the packaged unit's two others
    // ask whether `/etc/ssh` may be written, which it is not.
    let mut asked = vec![("ConditionPathExists", absent.as_str())];
    if kept {
        // Made once: never while the vault holds one.
        asked.push(("ConditionPathExists", held.as_str()));
    } else {
        // Only where PID 1 found no sealed key on the ESP and the
        // installation's mark, and said so before systemd started: never
        // while one is there, opened or not, refused or not (roadmap M4.278,
        // M4.276) -- the machine's -- and never where one was ever kept: a
        // key gone from the ESP is said, and no other made in its place. Where it
        // did not open -- another TPM, another Secure Boot state, a file
        // damaged, or an opening that did not end -- the start offers no
        // SSH rather than another identity, and is no start passed on
        // trial (ssh.service a check of the boot's). Where PID 1 could not
        // say, nothing is made either. And never in atomos Setup, whose
        // start neither seals a key nor serves one (decision 0260): making
        // and sealing a key belong to the installation.
        asked.push(("ConditionPathExists", SSH_HOST_KEY_TO_MAKE));
        asked.push((setup.as_str(), outside.as_str()));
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
    let keep = [PROGRAM, KEEP, ED25519, MADE];
    let once_made = [&keep[..]];
    systemd::change(
        image,
        &Changed {
            out_of_memory: None,
            unit: KEYGEN,
            layer: None,
            name: "20-atomos-ed25519",
            because: &[
                "Ed25519 alone (Q-128): whatever a machine makes is as strong as it can",
                "be, and Debian's `ssh-keygen -A` makes RSA and ECDSA keys beside it --",
                "under /run, where a start writes, never in /etc/ssh, the image's. What",
                "systemd says when it has made one, on the console and in the journal, is",
                "what keeps the key from one boot to the next.",
            ],
            description: Some(if kept {
                "Make this machine's SSH host key, which its vault keeps"
            } else {
                "Make this machine's SSH host key, which its TPM keeps"
            }),
            requires: &[],
            // Where the vault keeps it, asked only once it is open and has
            // said whether it holds one -- handed to it once made, kept, and
            // taken from where it was made -- by the unit module's rule for what hands
            // the keyring something to keep (Q-499).
            after: &[],
            start: &MAKE,
            then: if kept { &once_made } else { &[] },
            credentials: &[],
            environment: &[],
            groups: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            stop: &[],
            reloaded: &[],
            reload_cleared: false,
            logs: None,
        },
    )?;
    // The directory the key is made in, which systemd makes for the unit:
    // named from the key's path, as for every unit that writes it.
    let place = systemd::beneath_run(MADE);
    systemd::harden(
        image,
        &Daemon {
            unit: KEYGEN,
            layer: Layer::Agent,
            because: &[
                "sshd-keygen makes this machine's host key on a boot that has none,",
                "as root, in a directory of root's alone under /run, and -- where the",
                "machine keeps it -- hands it to the keyring over its socket. Nothing",
                "else, and no capability.",
            ],
            families: &[AddressFamily::Unix],
            capabilities: &[],
            user: DaemonUser::Root(Root::HostKeyMaking),
            writes: &[],
            runtime: Some(place.as_str()),
            alone: atomos_program_manifest::Alone {
                runtime: true,
                ..atomos_program_manifest::Alone::default()
            },
            devices: &[],
            system_calls: &[],
            lifted: &[],
        },
    )
}

/// The variable `ssh-keygen` and `ssh-add` find the agent's socket by.
const AGENT_SOCKET: Variable = match Variable::new("SSH_AUTH_SOCK") {
    Ok(variable) => variable,
    Err(_) => panic!("SSH_AUTH_SOCK is a variable a unit sets"),
};

/// The SSH server as the kernel's out-of-memory killer weighs it, in a
/// drop-in beside the host key's, read after every other of the unit's
/// ([`systemd::WEIGHED`]): at any process's weight
/// ([`atomos_config::schema::SSH_CONNECTION_WEIGHT`]) -- sshd takes its listener out of the
/// killer's reach itself, and every connection's process, a person's
/// shell with it, stays the killer's to take, whatever the layer the
/// server stands in weighs -- and running on where the killer ended one
/// connection's process (`OOMPolicy=continue`): systemd's own `stop` ended
/// the listener with it, and every login after it was refused (speed-r8).
fn weighed_as_any(image: &mut Rootfs) -> Result<(), Error> {
    systemd::change(
        image,
        &Changed {
            unit: UNIT,
            name: systemd::WEIGHED,
            slice: None,
            because: &[
                "sshd takes its listener out of the out-of-memory killer's reach itself and",
                "hands each connection the weight it started with: a person's shell stays the",
                "killer's to take, and the end of one connection's process ends nothing else.",
            ],
            description: None,
            requires: &[],
            after: &[],
            start: &[],
            then: &[],
            stop: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            reloaded: &[],
            reload_cleared: false,
            logs: None,
            out_of_memory: Some(systemd::OutOfMemory {
                weight: atomos_config::schema::SSH_CONNECTION_WEIGHT,
                outlives_a_killed_process: true,
            }),
        },
    )
}

/// The host key agent, and `sshd` signing through it.
///
/// An `ssh-agent` of its own, as a user of the moment that owns nothing that
/// outlasts it. It loads no library for anyone (`-P` with an empty list),
/// and binds its socket before it forks, so it listens once the command
/// systemd started has exited. The socket is the agent's own, `0600` (the
/// agent sets its own umask), and the agent itself answers root and its own
/// user alone: every root process that may pass by a file's permissions --
/// `sshd`, and any other root process not confined -- and no unit of root's
/// that atomos confines, which keeps no such power. None of its memory is
/// swapped out, and it may hold [`AGENT_FILES`] files open.
///
/// Where the machine's vault keeps the key ([`kept_agent`]), the unit's
/// main process is the keyring's `host-key`, which takes the key from the
/// keyring at the unit's first start of a boot and keeps it across the
/// unit's own restarts in systemd's store, so that a restart asks no keyring
/// that has ended (the coordinator's ruling on speed-r15 D-1 (a),
/// 2026-12-31). Where it does not ([`made_agent`]), the key is the unit's
/// credential, which systemd reads into the unit's own credential directory
/// as it starts it from `/run/atomos-ssh-host-key` -- into which the key
/// the TPM keeps is opened, or Debian's unit made one -- in memory, and
/// gone when the unit stops; the agent added it, and its public half is
/// written beside the name `sshd` is told.
///
/// `ssh.service` needs it and starts after it, in a drop-in beside Debian's
/// unit, which stays as it is; it is given no credential.
fn hold_the_key(image: &mut Rootfs, kept: bool) -> Result<(), Error> {
    let unit = format!("{SSH_HOST_KEY_AGENT}.service");
    let mut program = if kept {
        kept_agent(&unit)
    } else {
        made_agent(&unit)
    };
    // Never ended by the kernel for the machine's memory (decision 0354):
    // sshd signs nothing without it, and it cannot start again once the
    // keyring that gave it the key has ended.
    program.oom_score_adjust = atomos_config::memory::weight_of(&unit);
    let mut agent = Service::declared(program).in_layer(Layer::Trust);
    // Once the key exists: opened from the TPM before `sysinit.target` or
    // made this boot and sealed, or -- where the vault keeps it -- held by
    // the keyring.
    agent.after = vec![KEYGEN.to_owned()];
    // Where the vault keeps the key, the vault's gate is derived where the
    // unit is written, as for every unit that takes a secret of it: the
    // agent's own process takes it, shown the keyring's socket that gives
    // secrets ([`systemd::takes_from_the_keyring`]). systemd asks a
    // condition at every start but the ones it makes itself after an end
    // (`Restart=`): those serve the key from the store whether the keyring
    // runs or not. A start by hand -- a restart by hand among them -- asks
    // them again, and is skipped where the keyring has ended; the unit
    // inactive, systemd lets its store go (`FileDescriptorStorePreserve=`
    // left at its `restart`) -- said in the module's documentation; the
    // machine's next start is the way back.
    if !kept {
        // A key made at this start is served once it is sealed, never
        // before: a start cut while it seals served nothing, so no
        // identity anybody saw is lost with it; and one whose sealing is
        // refused -- no TPM, a boot configured from outside its image, a
        // version on trial -- serves none (roadmap M4.276). Where the key
        // was opened, the sealing's conditions skip it, which holds the
        // agent back from nothing.
        let seal = format!("{SSH_HOST_KEY_SEAL}.service");
        agent.after.push(seal.clone());
        agent.requires.push(seal);
    }
    agent.before = vec![UNIT.to_owned()];
    if kept {
        // The key is the device vault's: where that is refused at this
        // start -- lost, not open, not made or not known -- the agent is not
        // started, nor the server ([`held_with_the_device_vault`]): no host key made
        // anew in its place, and none said by nobody (D-20261225-0413-3).
        // Skipped by the condition on the device vault open, never failed:
        // its gate declares the refusal its success, and the server, a check
        // of the boot's assessment, holds no version on trial back for the
        // machine's state.
        agent
            .requires
            .push(atomos_config::schema::vault::KEPT_UNIT.to_owned());
        agent
            .after
            .push(atomos_config::schema::vault::KEPT_UNIT.to_owned());
        agent.conditions.push((
            "ConditionPathIsDirectory".to_owned(),
            atomos_config::schema::vault::KEPT.to_owned(),
        ));
        held_with_the_device_vault(image)?;
    }
    systemd::install(image, ID, &agent)?;
    systemd::change(
        image,
        &Changed {
            out_of_memory: None,
            unit: UNIT,
            layer: None,
            name: "20-atomos-host-key",
            because: &[
                "sshd signs with the host key through the agent that holds it, and never",
                "holds it itself (HostKeyAgent): it needs the agent, and starts after it.",
            ],
            description: None,
            requires: &[&unit],
            after: &[&unit],
            start: &[],
            then: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            stop: &[],
            reloaded: &[],
            reload_cleared: false,
            logs: None,
        },
    )
}

/// `ssh-agent` as both ways start it: no library loaded for anyone, at
/// its socket.
const AGENT: [&str; 5] = [
    "/usr/bin/ssh-agent",
    "-P",
    "",
    "-a",
    SSH_HOST_KEY_AGENT_SOCKET,
];

/// The socket in the agent's runtime directory at which the word after the
/// agent's start asks the unit's main process to add the key
/// ([`kept_agent`]).
const ADDING: &str = "/run/atomos-ssh-host-key-agent/adding";

/// The host key agent where the vault keeps the key (the coordinator's
/// ruling on speed-r15 D-1 (a), 2026-12-31): `atomos-keyring host-key` its
/// main process -- the one its store is told by -- which, at the unit's
/// first start of a boot, takes the key from the keyring itself, as the one
/// unit the keyring's table lets take it so (`take`, [`keep_the_key`]), and
/// at every later start of the boot reads it from the record systemd kept
/// for it in the unit's store (`FileDescriptorStoreMax=1`): the boot and the
/// key, in secret memory. A record of another boot counts as none; one that
/// cannot be read, or whose key is not the public half the first start
/// wrote -- kept with the unit's runtime directory across its restarts
/// (`RuntimeDirectoryPreserve=restart`) -- is refused, said, and nothing is
/// served. No credential of systemd's: its step at a restart would ask a
/// keyring that may have ended. Of `/run` it is shown the keyring's socket
/// that gives secrets, which the keyring lets any user connect to
/// (`atomos_keyring::give::reachable`), and its own directory. Ready once it listens at [`ADDING`], it is
/// followed by the agent, started by the unit itself -- a program of
/// atomos's starts no program --, and then by `atomos-keyring
/// host-key-added`, which asks it to add the key and ends once it is: the
/// unit is up, and `sshd` after it, only then. It ends with the agent, and
/// the unit is started again. systemd keeps the store while the unit is
/// neither inactive nor failed, or a job is queued for it, or it is to be
/// started again (`FileDescriptorStorePreserve=` left at its `restart`):
/// a stop by hand lets it go, and the next start asks the keyring.
fn kept_agent(unit: &str) -> ProgramManifest {
    let keyring = &atomos_programs::KEYRING;
    let public = format!("{SSH_HOST_KEY}.pub");
    ProgramManifest {
        kind: Kind::Notify,
        start_after: vec![
            AGENT.iter().map(|word| (*word).to_owned()).collect(),
            vec![
                keyring.path.to_owned(),
                "host-key-added".to_owned(),
                ADDING.to_owned(),
            ],
        ],
        kept_descriptors: std::num::NonZeroU8::new(1),
        boot_in: Some(BOOT),
        // Of `/run`, one of its own, and in it the keyring's socket that
        // gives secrets, which the keyring's runtime directory, root's
        // alone, shows nobody else of its user -- left out where it is not
        // there, as at a restart after the keyring ended.
        own_run: Some(vec![atomos_program_manifest::Shown::read(
            atomos_config::schema::vault::GIVE,
        )]),
        directories: atomos_program_manifest::Directories {
            runtime: vec![SSH_HOST_KEY_AGENT.to_owned()],
            runtime_preserved: atomos_program_manifest::Preserved::Restart,
            ..atomos_program_manifest::Directories::default()
        },
        ..agent_manifest()
    }
    .program(
        keyring,
        &[
            "host-key",
            unit,
            ED25519,
            SSH_HOST_KEY_AGENT_SOCKET,
            &public,
            ADDING,
        ],
    )
}

/// The variable the boot's identifier is handed to `host-key` in
/// (`atomos_keyring::host_key::BOOT`, the same name: held to it by this
/// module's tests).
pub(crate) const BOOT: Variable = match Variable::new("ATOMOS_BOOT") {
    Ok(variable) => variable,
    Err(_) => panic!("the boot's variable is a variable a unit sets"),
};

/// The host key agent where the vault does not keep the key: the agent its
/// main process, forking, the key its credential from [`MADE`], added by
/// `ssh-add` and its public half written by `ssh-keygen`.
fn made_agent(unit: &str) -> ProgramManifest {
    let credential = format!("/run/credentials/{unit}/{ED25519}");
    let words = |argv: &[&str]| argv.iter().map(|word| (*word).to_owned()).collect();
    ProgramManifest {
        kind: Kind::Forking,
        start: words(&AGENT),
        start_after: vec![
            words(&["/usr/bin/ssh-add", "-q", &credential]),
            // ssh-keygen prints the public half; a shell writes it down.
            words(&[
                "/bin/sh",
                "-c",
                &format!("exec /usr/bin/ssh-keygen -y -f {credential} > {SSH_HOST_KEY}.pub"),
            ]),
        ],
        stopped: Stopped::AsAnSshAgent,
        // Its socket, and UTC for its clock, as every agent's
        // ([`agent_manifest`]).
        environment: [
            (AGENT_SOCKET, SSH_HOST_KEY_AGENT_SOCKET.to_owned()),
            systemd::in_utc(),
        ]
        .into(),
        credentials: vec![(ED25519.to_owned(), MADE.to_owned())],
        ..agent_manifest()
    }
}

/// What [`kept_agent`] and [`made_agent`] share: restarted however it
/// ended and never given up -- `sshd` signs nothing without the agent --,
/// UTC for its clock, local sockets alone, no device, the unit's runtime
/// directory, and the agent's limits.
fn agent_manifest() -> ProgramManifest {
    ProgramManifest {
        // Restarted however it ended, and never given up: sshd signs
        // nothing without it ([`AGENT_RECOVERY`]).
        restart: Restart::Persisting(AGENT_RECOVERY),
        // UTC for its clock (`systemd::in_utc`): glibc's `syslog` reads no
        // zone file as it stamps its stop's message (measured, 2027-01-01),
        // neither the machine's nor another, which its profile does not
        // name.
        environment: [systemd::in_utc()].into(),
        network: Network::Unix,
        private_devices: true,
        directories: atomos_program_manifest::Directories {
            runtime: vec![SSH_HOST_KEY_AGENT.to_owned()],
            ..atomos_program_manifest::Directories::default()
        },
        limits: Limits {
            memory: Some("64M".to_owned()),
            tasks: Some(8),
            files: Some(AGENT_FILES),
            unswapped: true,
            ..Limits::default()
        },
        ..ProgramManifest::new(
            SSH_HOST_KEY_AGENT,
            "Hold this machine's SSH host key, which sshd signs with and never holds",
        )
    }
}

/// The SSH server where the device vault keeps its host key: started only
/// where the agent holds the key the keyring gave it at this boot -- its
/// public half, which the agent's first start writes once the keyring gave
/// the key, is there (`ConditionPathExists=`), and the keyring gives it only
/// where it holds the device vault open at this start (the agent's own
/// condition on [`KEPT`](atomos_config::schema::vault::KEPT)) -- so that
/// where it is refused the server is skipped, never failed -- the keyring
/// says the refusal at the error level, and the claims of SSH fail --, and
/// `boot-complete.target`, which requires it as a check of the boot's
/// assessment, is reached: the machine's state, never the version's. The
/// public half lies in the agent's runtime directory, which outlives the
/// agent's own restarts: a server started again with the agent after the
/// keyring ended starts (the coordinator's ruling on speed-r15 D-1 (a),
/// 2026-12-31), where a condition on the keyring's own directory, gone
/// with it, skipped it (measured, 2026-12-31). A server that fails for any
/// other cause fails the check as before. The packaged unit's own condition
/// asked again, as a drop-in of conditions resets the unit's.
fn held_with_the_device_vault(image: &mut Rootfs) -> Result<(), Error> {
    let public = format!("{SSH_HOST_KEY}.pub");
    systemd::condition(
        image,
        &Conditions {
            unit: UNIT,
            because: &[
                "The host key is the device vault's: where the keyring refuses that at this",
                "start -- lost, not open, not made or not known -- the server is not started,",
                "skipped and never failed, and no key is made anew in its place",
                "(D-20261225-0413-3). The machine is reached at its console then.",
            ],
            asked: &[
                // The packaged unit's own.
                ("ConditionPathExists", "!/etc/ssh/sshd_not_to_be_run"),
                // The agent's, written once the keyring gave it the key.
                ("ConditionPathExists", &public),
            ],
        },
    )
}

/// The keyring's table of the host key: this module's part of the keyring's.
/// The host key agent takes the key the vault keeps itself ([`kept_agent`]),
/// and the unit that makes it may hand it over, once (Q-128).
fn keep_the_key(image: &mut Rootfs) -> Result<(), Error> {
    let table = format!(
        "# Written by atomos: the host key agent takes the host key the vault keeps\n\
         # itself, and keeps it across its own restarts; the unit that makes it may\n\
         # hand it over, once (Q-128).\n\
         take\t{SSH_HOST_KEY_AGENT}.service\t{ED25519}\t{ED25519}\n\
         keep\t{KEYGEN}\t{ED25519}\n"
    );
    image
        .write(&key_table(), table.as_bytes(), 0o600)
        .map_err(|error| Error::tree(ID, "the table of the host key", error))
}

/// The host key of a machine whose vault keeps none, sealed to its TPM and
/// kept on the ESP it booted from, beside its machine ID (decision 0065).
///
/// Two units of atomos's own, each as root ([`Root::HostKey`]) with the TPM
/// alone of the devices, no capability and no socket. A key is made once in
/// a machine's life, at the installation's first start: every disk atomos
/// lays out carries the installation's mark on its ESP, which the sealing
/// takes away once the key is put, and PID 1 says a key is to be made only
/// where it finds no sealed key and the mark ([`SSH_HOST_KEY_TO_MAKE`]) --
/// a key gone from the ESP is said, never made anew (roadmap M4.276):
///
/// - **One opens it**, at every boot PID 1 handed it on at: before
///   `sysinit.target`, the one moment the image's signed PCR policy opens
///   what is sealed to it (decision 0065), `systemd-creds` opens it into
///   `/run/atomos-ssh-host-key`, under a name of its own first and then under the
///   key's, so
///   that Debian's unit finds a key and makes none. It opens PID 1's copy,
///   [`SSH_HOST_KEY_HANDED`], never the ESP's file: the ESP is not signed,
///   `systemd-creds` opens a credential however the credential says it is
///   sealed, and PID 1 hands on only one sealed exactly as the other unit
///   seals it (`atomos_init::sealed_key`) -- one it refused is never opened,
///   and is kept, said on the console as a key that does not open. One that
///   does not open -- another TPM, another Secure Boot state, a command
///   line from outside the image -- fails, said on the console: Debian's
///   unit makes no key where the ESP keeps one, so that start offers no SSH
///   rather than another identity, and the sealed key stays the machine's
///   ([`make_the_key`], [`sealing`]; roadmap M4.278). Once it stopped,
///   `atomos-init` asks whether the key is in place, and where it is not,
///   says in the journal and on the console why -- the cause it can read,
///   the kept key's public half -- that this start offers no SSH, and the
///   next step that cause names: never a restart where the cause stays at
///   every start (a db or dbx update, another TPM), whose step is
///   installing anew until the person's act of 06-setupacts
///   (`atomos_init::host_identity`, M4.276, M4.281).
/// - **The other seals one made at this boot** ([`sealing`]): once Debian's
///   unit has made it, which leaves the public half beside it and an opened
///   key does not, `atomos-init` says whether PCR 12 holds noughts -- the
///   sealing refused where it does not -- `systemd-creds` seals it to the
///   image's policy key for PCR 11 and to PCR 7 and PCR 12 by their values,
///   into the unit's own runtime directory, and `atomos-init` puts it on the
///   ESP in one process (`atomos_init::sealing`): the sealing proven, the
///   installation's mark there, the start shown to be no version's on
///   trial, its record put beside it, the key put by the one replacement
///   where no sealed key is -- never over one -- the mark taken away, and
///   the public half taken away, said with the new key's public half, and
///   as a warning with the old one's where a record lay without its key. The host key agent starts after it and needs it: a key is served
///   only once it is sealed. A machine with
///   no TPM, or whose ESP is not mounted, fails it, said on the console,
///   and offers no SSH.
///
/// With them decision 0065's barrier, as the first units that open a sealed
/// secret bring it ([`systemd::hold_the_pcr_barrier`]). The host key agent
/// is given the key from `/run/atomos-ssh-host-key`, as it is read there for the
/// whole boot
/// (`docs/modules/ssh.md`).
fn seal_the_key(image: &mut Rootfs, step: &Step) -> Result<(), Error> {
    let name = format!("--name={ED25519}");
    let open = opening(&name);
    let seal = sealing(&name);
    let directory = directory_of_the_sealed_key();
    systemd::install(image, ID, &directory)?;
    systemd::install(image, ID, &open)?;
    systemd::install(image, ID, &seal)?;
    systemd::hold_the_pcr_barrier(image, step)
}

/// Where systemd's own tools write what they log (`SYSTEMD_LOG_TARGET`):
/// set to their standard error by a unit whose filter refuses the
/// journal's socket.
const LOG_TARGET: Variable = match Variable::new("SYSTEMD_LOG_TARGET") {
    Ok(variable) => variable,
    Err(_) => panic!("SYSTEMD_LOG_TARGET is a variable a unit sets"),
};

/// `program` as each unit of [`seal_the_key`]'s runs: once, standing, as
/// root for the host key, its reason for a key not kept leaving the machine
/// as it is said, within [`SEALING_LIMIT`] -- and with the TPM where it
/// reaches it (`tpm`); the one that makes the directory reaches no device.
fn of_the_sealed_key(mut program: ProgramManifest, tpm: bool) -> ProgramManifest {
    program.kind = Kind::Standing;
    program.restart = Restart::Never;
    program.user = User::Root(Root::HostKey);
    // Why a key is not kept leaves the machine as it is said.
    program.standard_error = Output::JournalAndConsole;
    program.limits.time = Some(SEALING_LIMIT.to_owned());
    if tpm {
        program.devices = vec![Device::Tpm];
        program.groups = vec![systemd::TPM_GROUP.to_owned()];
        // `systemd-creds` logs to its standard error, which the unit hands
        // the journal: by default it tries the journal's own socket first,
        // a family the unit may not open, and its filter's refusal is a
        // refusal as every other (measured on a test image, 2026-12-29;
        // the coordinator's ruling of that day on denialsall's review).
        program.environment = [(LOG_TARGET, "console".to_owned())].into_iter().collect();
    }
    program
}

/// `program` writing in `/run/atomos-ssh-host-key`, as every unit that makes,
/// opens or seals the key does: systemd makes the directory as it starts
/// it, root's alone, and keeps it once it ends, for the next of them and for
/// the agent, whose credential systemd reads from there.
fn the_key_s_place(program: &mut ProgramManifest) {
    program.directories.runtime = vec![systemd::beneath_run(MADE)];
    program.directories.runtime_preserved = atomos_program_manifest::Preserved::Yes;
    program.directories.alone.runtime = true;
}

/// The unit that opens the sealed host key PID 1 handed on, named to
/// `systemd-creds` as `name`, before `sysinit.target` ([`seal_the_key`]).
/// Nothing for it to open where PID 1 handed none on: a first boot, or a
/// key it refused.
fn opening(name: &str) -> Service {
    let opened = opened();
    let mut program = ProgramManifest::new(
        SSH_HOST_KEY_OPEN,
        "Open this machine's SSH host key, which its TPM keeps",
    )
    .running(&[
        "/usr/bin/systemd-creds",
        "decrypt",
        name,
        &format!("--tpm2-signature={POLICY_SIGNATURE}"),
        SSH_HOST_KEY_HANDED,
        &opened,
    ]);
    program.start_after = vec![vec![
        "/usr/bin/mv".to_owned(),
        "-T".to_owned(),
        opened.clone(),
        MADE.to_owned(),
    ]];
    // However it ended, the half-written key taken away, and then, where no
    // key is in place, said in the journal that this start offers no SSH
    // and the next step (M4.278, M4.281).
    program.stop_after = vec![
        vec!["/usr/bin/rm".to_owned(), "-f".to_owned(), opened],
        vec![
            atomos_programs::INIT.path.to_owned(),
            SSH_HOST_KEY_OPENED_SAID.to_owned(),
        ],
    ];
    the_key_s_place(&mut program);
    let mut open = Service::declared(of_the_sealed_key(program, true))
        .in_layer(Layer::Trust)
        .at_boot(
            Stage::SystemInitialisation,
            "the host key PID 1 handed on is opened before the SSH server starts",
        );
    open.ordering = systemd::Ordering::Early;
    // Before the moment the signed policy is signed for ends, which
    // `systemd-pcrphase-sysinit.service` ends after `sysinit.target`, and
    // before Debian's unit asks whether there is a key.
    open.after = std::iter::once("tpm2.target")
        .chain(systemd::EARLY_TPM_UNITS.iter().copied())
        .map(str::to_owned)
        .collect();
    open.before = vec!["sysinit.target".to_owned(), KEYGEN.to_owned()];
    // Not in atomos Setup, whose PCRs the seal is not bound to and whose
    // opening the TPM refuses (decision 0260).
    open.conditions = vec![
        (
            "ConditionPathExists".to_owned(),
            SSH_HOST_KEY_HANDED.to_owned(),
        ),
        systemd::outside_setup(),
    ];
    open
}

/// The unit that seals a host key made at this boot, named to
/// `systemd-creds` as `name` ([`seal_the_key`]): `atomos-init` asked first
/// whether a key may be sealed at this boot, `systemd-creds` sealing it into
/// the unit's own runtime directory, and `atomos-init` putting it on the
/// ESP, the one process that writes there (`atomos_init::sealing`).
///
/// Each of its commands is the first process of a PID namespace of its own,
/// and systemd 257 may count one done while it still runs and start the
/// next beside it (roadmap M24.79 as amended 2026-12-28): so nothing here
/// rests on the command before having ended. What puts the key on the ESP
/// proves itself what it acts on -- PCR 12 noughts, the credential there,
/// whole and sealed as PID 1 holds a key to -- and takes its steps in one
/// process, in one order: a sealing counted done before it wrote leaves
/// nothing to put, refused and said, and the sealed key as it was.
fn sealing(name: &str) -> Service {
    let mut program = ProgramManifest::new(
        SSH_HOST_KEY_SEAL,
        "Seal this machine's SSH host key to its TPM, which keeps it",
    )
    .program(&atomos_programs::INIT, &[SSH_HOST_KEY_KEEP]);
    program.start_before = vec![
        vec![
            atomos_programs::INIT.path.to_owned(),
            SSH_HOST_KEY_SEALING_ALLOWED.to_owned(),
        ],
        [
            "/usr/bin/systemd-creds",
            "encrypt",
            name,
            "--with-key=tpm2-with-public-key",
            &format!("--tpm2-public-key={POLICY_KEY}"),
            "--tpm2-public-key-pcrs=11",
            "--tpm2-pcrs=7+12",
            MADE,
            SSH_HOST_KEY_SEALED_NOW,
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    ];
    // Made empty as the unit starts, and gone with it: what lies there is
    // this start's sealing.
    program.directories.runtime = vec![SSH_HOST_KEY_SEAL.to_owned()];
    // The key's own place, which the unit that made it left: written, for
    // the public half taken away once sealed, but not made again, so that
    // this start's sealing alone is made empty and taken away with it.
    program.writable = vec![
        SSH_HOST_KEY_PLACE.to_owned(),
        SSH_HOST_KEY_DIRECTORY.to_owned(),
    ];
    let mut seal = Service::declared(of_the_sealed_key(program, true))
        .in_layer(Layer::Trust)
        .with(
            UNIT,
            "a host key made at this start is sealed as the server starts, so that every later \
             start opens the same key",
        );
    seal.after = vec![
        KEYGEN.to_owned(),
        "tpm2.target".to_owned(),
        format!("{SSH_HOST_KEY_DIRECTORY_UNIT}.service"),
    ];
    // Its directory there before its sandbox is: `ReadWritePaths=` names it.
    seal.requires = vec![format!("{SSH_HOST_KEY_DIRECTORY_UNIT}.service")];
    // A key made at this boot: Debian's unit writes its public half beside
    // it, and a key opened from the TPM has none. Only where PID 1 found no
    // sealed key on the ESP and the installation's mark: one there is the
    // machine's, opened or not, refused or not, and one gone was the
    // machine's too (roadmap M24.79 as amended 2026-12-28, M4.278, M4.276). Debian's unit makes none elsewhere either, so nothing is
    // there to seal; the condition holds the sealing to the same file all
    // the same, as a key put in its place under /run by anything else is no key of this
    // start's to keep. What PID 1 left before systemd started decides,
    // which no unit's state does; and `atomos-init` asks the ESP again
    // itself, and refuses to put a key where one is or where the mark is
    // not, before it puts anything there.
    // Never in atomos Setup, whose PCRs the seal is not bound to (decision
    // 0260), as Debian's unit makes no key there either. This condition
    // alone keeps Setup out: the unit shows `atomos-init` no
    // `/proc/cmdline` (`ProcSubset=pid`), so it cannot tell Setup's start
    // itself -- a counted one it reads as not known, and refuses; an
    // uncounted one as uncounted.
    seal.conditions = vec![
        ("ConditionPathExists".to_owned(), format!("{MADE}.pub")),
        (
            "ConditionPathExists".to_owned(),
            SSH_HOST_KEY_TO_MAKE.to_owned(),
        ),
        systemd::outside_setup(),
    ];
    seal
}

/// The unit that makes [`SSH_HOST_KEY_DIRECTORY`] on an ESP that has none:
/// the one program that may write the ESP's atomos directory, and it runs
/// `mkdir` alone -- so that the unit that seals, which reads the key and
/// speaks to the TPM, writes that directory and nothing beside it, the
/// machine ID least of all. Once in a machine's life, as the ESP keeps it.
fn directory_of_the_sealed_key() -> Service {
    let mut program = ProgramManifest::new(
        SSH_HOST_KEY_DIRECTORY_UNIT,
        "Make the directory of the ESP this machine's sealed SSH host key is kept in",
    )
    .running(&["/usr/bin/mkdir", SSH_HOST_KEY_DIRECTORY]);
    // The ESP's directory of atomos's, where `atomos-init` keeps the
    // machine ID and the sealed key's directory is made: by its one
    // spelling, as the kernel names it.
    program.writable = vec![format!(
        "{}/{}",
        atomos_image_names::ESP,
        atomos_image_names::ESP_DIRECTORY
    )];
    let mut directory = Service::declared(of_the_sealed_key(program, false)).in_layer(Layer::Trust);
    directory.conditions = vec![(
        "ConditionPathIsDirectory".to_owned(),
        format!("!{SSH_HOST_KEY_DIRECTORY}"),
    )];
    directory
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::ssh::wire::TooLong;

    use super::{BOOT, DEBIANS_LOCALE_READ, DEBIANS_STACK, sshd_stack, unwritten};

    /// Verifies: REQ-CLI-297. Technique: partition. Oracle: specification
    /// (Debian's stack holds its read of the locale once; atomos's, made
    /// from it, holds none of it and the command line's locale once).
    #[test]
    fn atomos_s_sshd_stack_takes_debian_s_locale_read_out_once() {
        assert_eq!(DEBIANS_STACK.matches(DEBIANS_LOCALE_READ).count(), 1);
        let ours = sshd_stack();
        assert!(!ours.contains("envfile=/etc/default/locale"), "{ours}");
        assert_eq!(
            ours.matches("conffile=/etc/security/command-line-locale.conf")
                .count(),
            1,
            "{ours}"
        );
    }

    /// Verifies: the agent's unit hands the boot's identifier in the
    /// variable `atomos-keyring host-key` reads it from (the coordinator's
    /// ruling on speed-r15 D-1 (a), 2026-12-31). Technique: equality of
    /// two names. Oracle: the keyring's own constant.
    #[test]
    fn the_boot_is_handed_where_the_keyring_reads_it() {
        assert_eq!(BOOT.to_string(), atomos_keyring::host_key::BOOT);
    }

    /// Verifies: a revocation list the vault refuses to write stops the
    /// build, naming this module and the field. Technique: partition (the
    /// one refusal). Oracle: specification (the vault's refusal, said
    /// whole).
    #[test]
    fn a_revocation_list_the_vault_cannot_write_is_said_by_this_module() {
        let refused = atomos_vault::ssh::Error::TooLong(TooLong {
            field: "comment",
            length: 1 << 32,
        });
        assert_eq!(
            unwritten(refused).to_string(),
            "ssh: the revocation list cannot be written: the comment is 4294967296 bytes, more \
             than an SSH string holds (4294967295 bytes)"
        );
    }
}
