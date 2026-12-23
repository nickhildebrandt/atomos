// SPDX-License-Identifier: Apache-2.0

//! `ssh` — remote access for the accounts the `ssh` block names.
//!
//! The block is the one way in by SSH that is built. The owner's default of
//! 2026-12-16 -- the administrators' shell on wherever a machine provides
//! services or serves networks, off elsewhere, a read-only diagnostics
//! principal on every machine -- is one of the SSH CA's short-lived
//! certificates (Q-392), and this module is rebuilt on it (roadmap M18.11).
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
//!   key in `/etc/ssh` as well (`docs/modules/ssh.md`). `sshd` is told the public half
//!   alone (`HostKey`) and where the agent answers (`HostKeyAgent`,
//!   OpenSSH's own option), and each connection's monitor asks the agent to
//!   sign its key exchange -- before the login and at every new exchange of
//!   keys after. So `ssh.service` is given no credential at all, and the
//!   build's audit has nothing of it to refuse (§12b: a unit of root's given
//!   a credential by the keyring may open no `AF_UNIX` socket).
//!
//!   Where the agent's key comes from is the machine's to say. One with a
//!   pool keeps it ([Q-128](../../../docs/decisions/0033-the-runtime-vault.md)):
//!   the first boot makes it, and the same unit hands it to the keyring once
//!   made -- the keyring keeps it in the vault's runtime half, on the pool,
//!   and takes it from `/etc/ssh` -- and from then on systemd asks the
//!   keyring for it whenever the agent starts, into the agent's own
//!   credential directory, in memory (`LoadCredential=`). The unit that
//!   makes keys asks whether the vault holds one, so it is made once. A
//!   machine whose vault keeps none -- one with no pool -- keeps it sealed
//!   to its TPM, on the ESP it booted from (decision 0065): opened into
//!   `/etc/ssh` before `sysinit.target` at every boot, or made there and
//!   sealed on a boot that has none, and systemd reads it from there for the agent. One way of
//!   signing on every machine, and on none a host key that changes at every
//!   boot -- which would teach its administrators to accept a changed key,
//!   the one warning SSH has against an impostor. Debian's unit runs under
//!   the baseline every unit of atomos's carries, by a drop-in as well.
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
//! ## The administrators' principals
//!
//! An administrator reaches a machine with the rights they hold on it
//! ([decision 0096]) as a principal: an account of its own, whose keys are
//! those of the administrators who hold its right on this machine -- `full`
//! among them -- in a file of root's that the project's signed list is the
//! only source of, and whose shell is its one program, which does what the
//! right allows and refuses every command a client asks for. Today there is
//! one, `atomos-diagnostics`, for `diagnostics`: its program says the
//! machine's state and changes nothing. An administrator whose rights do not
//! reach this machine has no key here at all, and a machine nobody holds
//! the right on has no such account. Its keys are its account's file of
//! [`SSH_AUTHORISED_KEYS`], as every account's are; a `Match` block at the
//! end of `/etc/ssh/sshd_config.d/10-atomos.conf` takes the terminal away;
//! the account is allowed beside `ssh.users`.
//!
//! [decision 0096]: ../../../docs/decisions/0096-the-administrators-rights.md
//!
//! **The port is not configurable.** A non-standard port is obscurity, and the
//! firewall already decides who may reach it — `reachable_from` is a firewall
//! statement and is read by [`crate::firewall`], not here.

use std::fmt::Write as _;

use atomos_config::expectations::{
    SSH_AUTHORISED_KEYS, SSH_CIPHERS, SSH_CLIENT_CONFIGURATION, SSH_DIAGNOSTICS_PROGRAM,
    SSH_HOST_CERTIFICATE, SSH_HOST_KEY, SSH_HOST_KEY_AGENT, SSH_HOST_KEY_AGENT_SOCKET,
    SSH_HOST_KEY_DIRECTORY, SSH_HOST_KEY_HANDED, SSH_HOST_KEY_OPEN, SSH_HOST_KEY_SEAL,
    SSH_HOST_KEY_SEALED, SSH_KEX, SSH_KNOWN_HOSTS, SSH_MACS, SSH_REVOKED_HOSTS, authorised_keys,
};
use atomos_config::layers::Layer;
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_vault::administrator::rights::Principal;

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{
    self, Changed, Checked, Conditions, Daemon, Device, Kind, Limits, Network, Output, Restart,
    Root, Service, Stopped, User,
};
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

/// The one host key a machine has: Ed25519 alone, as whatever a machine makes
/// is as strong as it can be (Q-128). Its name is the vault entry's, and the
/// credential's the host key agent is given it as.
const ED25519: &str = "ssh_host_ed25519_key";

/// How many files the host key agent may hold open: one for each connection
/// `sshd` serves, whose monitor keeps its connection to the agent for its
/// whole life -- systemd's own 1024 would leave the thousandth unsigned.
const AGENT_FILES: u32 = 65_536;

/// Where Debian's `sshd-keygen` makes it.
const MADE: &str = "/etc/ssh/ssh_host_ed25519_key";

/// The table of who is given and who keeps the host key: this module's part
/// of the keyring's.
const TABLE: &str = "/etc/atomos/credentials.d/ssh";

/// Where a host key opened from the TPM is written before it is put in
/// place, so that a key half written is never taken for one.
const OPENED: &str = "/etc/ssh/ssh_host_ed25519_key.opened";

/// Where a host key sealed to the TPM is written on the ESP before it takes
/// the sealed key's name: an eight-and-three name beside it.
const SEALING: &str = "/efi/EFI/atomos/ssh/host.new";

/// Where the sealed key a new one replaced is set aside: the last one, an
/// eight-and-three name as the others.
const REPLACED: &str = "/efi/EFI/atomos/ssh/host.old";

/// The unit that makes the sealed key's directory ([`directory_of_the_sealed_key`]).
const SSH_HOST_KEY_DIRECTORY_UNIT: &str = "atomos-ssh-host-key-directory";

/// The ESP's directory of atomos's, where `atomos-init` keeps the machine ID
/// and the sealed key's directory is made.
const ESP_DIRECTORY: &str = "/efi/EFI/atomos";

/// systemd's units that reach the TPM before `sysinit.target` as the opening
/// unit does, which it starts after: each measures into a PCR -- the machine
/// ID, a file system -- or makes the storage root key, and a PCR measured
/// while `systemd-creds` holds a policy session open fails that session
/// (`TPM_RC_PCR_CHANGED`, 0x128), which it starts again a bounded number of
/// times -- 30 in systemd 257 (`RETRY_UNSEAL_MAX`). A booted machine showed
/// it: PCR 15 measured in the middle of the opening, which then took 3
/// seconds and six sessions. Ordered after them, the opening on the emulated
/// TPM still starts its session again three or four times, with no
/// measurement systemd records -- a cause not yet found, well inside the 30.
const EARLY_TPM_UNITS: [&str; 4] = [
    "systemd-tpm2-setup-early.service",
    "systemd-tpm2-setup.service",
    "systemd-pcrmachine.service",
    "systemd-pcrfs-root.service",
];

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

/// What the server step installs: the server, and where the machine's
/// vault keeps no host key what systemd seals it to the TPM with.
fn packages(config: &Config) -> Vec<&'static str> {
    let sealed = config
        .runtime_vault_pool()
        .is_none()
        .then_some(systemd::TPM_STACK);
    std::iter::once(PACKAGE)
        .chain(sealed.into_iter().flatten().copied())
        .collect()
}

/// What a step says of where its host key comes from, by whether the
/// machine keeps it in its vault: the server step's input, so that a machine
/// that starts keeping its key there is built again.
fn host_key(config: &Config) -> &'static str {
    if config.runtime_vault_pool().is_some() {
        "kept in the vault"
    } else {
        "sealed to the TPM"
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
    // The one file the keys are in, which `users` writes: root's, in the
    // image, never the account's home -- which the person, a program of
    // theirs, or a filesystem mounted over it could add a key to, past every
    // check on them. OpenSSH's own default reads two in the home, the second
    // `authorized_keys2`, which nothing here writes and a copy could.
    ("AuthorizedKeysFile", SSH_AUTHORISED_KEYS),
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
        &[systemfile::ID, systemd::ID, apt::ID, account::ID]
    }

    /// openssh-server's server and the unit that makes its host key, which this
    /// module enables itself.
    fn package_units(&self) -> &'static [&'static str] {
        &[UNIT, KEYGEN]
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

        let certificate = config.ssh_hosts.certificate.as_deref();
        let diagnosing = config.principal(Principal::Diagnostics);
        let principals = if diagnosing.is_empty() {
            ""
        } else {
            Principal::Diagnostics.account()
        };

        // Two steps: the server, which is the same for every configuration
        // that has one, and who may log in, which is what an operator edits --
        // a step of its own the plan can put last, so that letting somebody
        // else in does not install the server again (Q-106). A third where
        // an administrator reaches the machine as its diagnostics principal.
        let mut steps = vec![
            systemd::Failed::carried(
                apt::installing(
                    Step::new(ID, "Install OpenSSH server", crate::limits::INSTALLS),
                    packages(config),
                ),
                config,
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
            .with("principals", principals)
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
        if let Some(first) = diagnosing.first() {
            let names: Vec<&str> = diagnosing
                .iter()
                .map(|appointed| appointed.name.as_str())
                .collect();
            let step = account::DATABASES
                .iter()
                .fold(
                    Step::new(
                        ID,
                        format!("Let administrators diagnose: {}", names.join(", ")),
                        crate::limits::WRITES,
                    ),
                    |step, file| step.reads(Place::path(file)).writes(Place::path(file)),
                )
                .writes(Place::path(authorised_keys(
                    Principal::Diagnostics.account(),
                )))
                .writes(Place::path(SSH_DIAGNOSTICS_PROGRAM))
                .with(
                    DIAGNOSTICS,
                    config
                        .principal_keys(Principal::Diagnostics)
                        .unwrap_or_default(),
                )
                .declared("administrators.rights", Some(first.defined));
            steps.push(step);
        }
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        // The step that names who may log in writes that; the principal's
        // makes its account; the other installs the server.
        if let Some(keys) = step.inputs.get(DIAGNOSTICS) {
            return diagnosing(build, keys);
        }
        if let Some(authority) = step.inputs.get(AUTHORITY) {
            return trust(build, step, authority);
        }
        let Some(allowed) = step.inputs.get("users") else {
            let kept = step.inputs.get("host_key").map(String::as_str) == Some("kept in the vault");
            return install_the_server(build, step, kept);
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
        let principals: Vec<&str> = step
            .inputs
            .get("principals")
            .map_or("", String::as_str)
            .split(SEPARATOR)
            .filter(|name| !name.is_empty())
            .collect();
        for account in &principals {
            let _ = writeln!(contents, "AllowUsers {account}");
        }
        let _ = writeln!(
            contents,
            "\n# The host key: Ed25519 alone (Q-128), held by an agent of its own. sshd\n\
             # is told its public half, beside this name, and asks the agent to sign:\n\
             # it never holds the private half.\nHostKey {SSH_HOST_KEY}\nHostKeyAgent \
             {SSH_HOST_KEY_AGENT_SOCKET}"
        );
        let certificate = step
            .inputs
            .get(CERTIFICATE)
            .map(String::as_str)
            .filter(|certificate| !certificate.is_empty());
        if let Some(certificate) = certificate {
            let _ = writeln!(
                contents,
                "\n# The project's SSH host authority's certificate of that key, for this\n\
                 # machine's names (decision 0268): what a client trusts in place of the key.\n\
                 HostCertificate {SSH_HOST_CERTIFICATE}"
            );
            build
                .image
                .write(
                    SSH_HOST_CERTIFICATE,
                    format!("{certificate}\n").as_bytes(),
                    0o644,
                )
                .map_err(|error| Error::tree(ID, "the host certificate", error))?;
        }
        if !principals.is_empty() {
            let _ = writeln!(
                contents,
                "\n# The administrators' principals (decision 0096): no terminal. Their keys\n\
                 # are each principal's file of root's, as every account's are.\n\
                 # Last in the file, where a Match block ends."
            );
            for account in &principals {
                let _ = writeln!(contents, "Match User {account}\n    PermitTTY no");
            }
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
    .writes(Place::path(SSH_CLIENT_CONFIGURATION))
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

/// The machine's SSH client told to trust the project's authority `key` for
/// the names `step` carries, and to refuse every key it carries as revoked:
/// OpenSSH's global `known_hosts`, the key revocation list, and the client
/// settings that name it.
fn trust(build: &mut Build<'_>, step: &Step, key: &str) -> Result<(), Error> {
    let patterns = step.inputs.get("patterns").map_or("", String::as_str);
    let revoked: Vec<atomos_vault::administrator::PublicKey> = step
        .inputs
        .get("revoked")
        .map_or("", String::as_str)
        .lines()
        .filter_map(|line| atomos_vault::ssh::host_key(line).ok())
        .collect();
    build
        .image
        .write(
            SSH_REVOKED_HOSTS,
            &atomos_vault::ssh::revocation_list(&revoked, "the project's SSH host keys revoked"),
            0o644,
        )
        .map_err(|error| Error::tree(ID, "the revocation list", error))?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: SSH_KNOWN_HOSTS.to_owned(),
            contents: trusted(patterns, key, step.inputs.get(PREVIOUS)),
            because: "the project's SSH host authority (decision 0268)".to_owned(),
        },
    )?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: SSH_CLIENT_CONFIGURATION.to_owned(),
            contents: client_configuration(patterns),
            because: "the project's SSH host keys revoked, and its machines never taken on \
                      trust (decision 0268)"
                .to_owned(),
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

/// What the machine's own SSH client is told of the project's machines,
/// `known_hosts`' comma-separated `patterns`: every host key held to the
/// revocation list; and a machine of the project taken by its certificate
/// alone -- a key the authority did not certify is refused, never offered
/// to be trusted, as OpenSSH's default `ask` would. The `Host` block last:
/// `ssh_config` reads this file at its start, before its own `Host *`.
fn client_configuration(patterns: &str) -> String {
    format!(
        "RevokedHostKeys {SSH_REVOKED_HOSTS}\n\nHost {}\n    StrictHostKeyChecking yes\n",
        patterns.replace(',', " ")
    )
}

/// The account every image has, which logs in only where `ssh.users` names
/// it (Q-178).
const ROOT: &str = "root";

/// The input the diagnostics principal's step carries its keys in, as
/// [`Config::principal_keys`] writes them.
const DIAGNOSTICS: &str = "diagnostics";

/// The diagnostics principal (decision 0096): its account, whose shell is
/// its one program, the program, and the keys that log in to it, a line
/// each administrator holds the right by, in the account's file of root's
/// as every account's keys are ([`account::authorise`]).
fn diagnosing(build: &mut Build<'_>, keys: &str) -> Result<(), Error> {
    let name = Principal::Diagnostics.account();
    account::install(
        build.image,
        &Account::service(name).restricted_to(SSH_DIAGNOSTICS_PROGRAM),
    )?;
    build
        .image
        .write(SSH_DIAGNOSTICS_PROGRAM, DIAGNOSE.as_bytes(), 0o755)
        .map_err(|error| Error::tree(ID, "the diagnostics principal's program", error))?;
    let lines: Vec<String> = keys.lines().map(str::to_owned).collect();
    account::authorise(build.image, name, &lines)
}

/// The diagnostics principal's program: the machine's name, its version and
/// kernel, how long it has run, its load, its memory, systemd's word for its
/// state and every unit that failed -- each read where any account reads it,
/// none changed. `sshd` runs it as the account's shell: with no argument for
/// a login, and with `-c` and the command a client asked for, which it
/// refuses.
const DIAGNOSE: &str = r#"#!/bin/sh
# Written by atomos: the diagnostics principal's one program, and its
# account's shell -- says the machine's state and changes nothing
# (decision 0096). Whatever a client asks, this is what runs.
# Changes here are replaced on the next build; change the configuration instead.
set -euf
refused() { echo "refused: $*" >&2; exit 2; }
[ "$#" -eq 0 ] || refused "a command, where the machine's state alone is said"
read -r machine < /proc/sys/kernel/hostname
read -r kernel < /proc/sys/kernel/osrelease
version=unknown
while IFS='=' read -r key value; do
    if [ "$key" = IMAGE_VERSION ]; then
        value=${value#'"'}
        version=${value%'"'}
    fi
done < /etc/os-release
read -r up _ < /proc/uptime
up=${up%.*}
read -r one five fifteen _ < /proc/loadavg
total=0 available=0
while read -r key value _; do
    case $key in
        MemTotal:) total=$((value / 1024)) ;;
        MemAvailable:) available=$((value / 1024)) ;;
    esac
done < /proc/meminfo
state=$(systemctl is-system-running 2>/dev/null) || :
printf '%-8s %s
'     machine "$machine"     version "$version"     kernel "$kernel"     up "$((up / 86400)) days $((up % 86400 / 3600)) hours $((up % 3600 / 60)) minutes"     load "$one $five $fifteen"     memory "$available of $total MiB available"     state "${state:-unknown}"
systemctl --failed --plain --no-legend --no-pager 2>/dev/null | while read -r unit _; do
    printf '%-8s %s
' failed "$unit"
done
"#;

/// The server -- its host keys, which its script made in the sandbox, taken
/// out by the package facility -- the unit that makes a machine's own key --
/// Ed25519 alone -- on its first boot, confined, and the agent that holds it
/// for `sshd`; where the machine's vault keeps it (Q-128), the same unit
/// handing it to the keyring, and the agent given it from there; where it
/// does not, the key sealed to the TPM and opened from it (decision 0065).
fn install_the_server(build: &mut Build<'_>, step: &Step, kept: bool) -> Result<(), Error> {
    apt::install(build, &Request::declared(step)?)?;
    make_the_key(build.image, kept)?;
    systemd::enable(build.image, KEYGEN, UNIT)?;
    hold_the_key(build.image, kept)?;
    if kept {
        keep_the_key(build.image)?;
    } else {
        seal_the_key(build.image, step)?;
    }
    systemd::enable(build.image, UNIT, "multi-user.target")?;
    // The agent's way in, which stands in the base (decision 0152).
    systemd::place(build.image, UNIT, Layer::Agent)?;
    // The way its administrators reach the machine: a version without it is
    // one nobody mends from afar (Q-383).
    systemd::boot_critical(build.image, UNIT, systemd::Failed::declared(step)?)
}

/// Debian's unit that makes the host key, as this image runs it: on a boot
/// that has none -- one whose vault holds none, or whose TPM opened none --
/// Ed25519 alone, saying what keeps the key, handing it to the vault where
/// that does, and under the baseline.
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
            slice: None,
            name: "20-atomos-ed25519",
            because: &[
                "Ed25519 alone (Q-128): whatever a machine makes is as strong as it can",
                "be, and Debian's `ssh-keygen -A` makes RSA and ECDSA keys beside it. What",
                "systemd says when it has made one, on the console and in the journal, is",
                "what keeps the key from one boot to the next.",
            ],
            description: Some(if kept {
                "Make this machine's SSH host key, which its vault keeps"
            } else {
                "Make this machine's SSH host key, which its TPM keeps"
            }),
            // Asked only once the keyring has said whether the vault holds one,
            // and handed to it once made: kept, and taken from /etc/ssh. And
            // never without it: a keyring whose vault did not open says
            // nothing of the key the vault keeps, and a key made then would
            // be a host key nobody vouched for, in place of the machine's
            // (decision 0152 §7: what needs a secret does not start).
            requires: if kept {
                &["atomos-keyring.service"]
            } else {
                &[]
            },
            after: if kept {
                &["atomos-keyring.service"]
            } else {
                &[]
            },
            start: &make,
            then: if kept { &once_made } else { &[] },
            credentials: &[],
            environment: &[],
            groups: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            reloaded: &[],
        },
    )?;
    systemd::harden(
        image,
        &Daemon {
            unit: KEYGEN,
            layer: Layer::Agent,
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
            configuration_mode: None,
            devices: &[],
            system_calls: &[],
            lifted: &[],
        },
    )
}

/// The host key agent, and `sshd` signing through it.
///
/// An `ssh-agent` of its own, as a user of the moment that owns nothing that
/// outlasts it: the key is its credential, which systemd reads into the
/// unit's own credential directory as it starts it -- from the keyring where
/// the machine's vault keeps the key, from `/etc/ssh` where it does not, into
/// which the key the TPM keeps is opened or Debian's unit made one -- in
/// memory, and gone when the unit stops. The agent
/// binds its socket before it forks, so the unit is up once the program
/// systemd started has exited; then the key is added to it, and its public
/// half written beside the name `sshd` is told. The socket is the agent's
/// own, `0600` (the agent sets its own umask), and the agent itself answers
/// root and its own user alone: every root process that may pass by a
/// file's permissions -- `sshd`, and any other root process not confined --
/// and no unit of root's that atomos confines, which keeps no such power. It
/// loads no library for anyone (`-P` with an empty list). None of its
/// memory is swapped out, and it may hold [`AGENT_FILES`] files open.
///
/// `ssh.service` needs it and starts after it, in a drop-in beside Debian's
/// unit, which stays as it is; it is given no credential.
fn hold_the_key(image: &mut Rootfs, kept: bool) -> Result<(), Error> {
    use atomos_config::schema::vault::GIVE;
    let unit = format!("{SSH_HOST_KEY_AGENT}.service");
    let credential = format!("/run/credentials/{unit}/{ED25519}");
    let words = |argv: &[&str]| argv.iter().map(|word| (*word).to_owned()).collect();
    let agent = Service {
        kind: Kind::Forking,
        start: words(&[
            "/usr/bin/ssh-agent",
            "-P",
            "",
            "-a",
            SSH_HOST_KEY_AGENT_SOCKET,
        ]),
        start_after: vec![
            words(&["/usr/bin/ssh-add", "-q", &credential]),
            // ssh-keygen prints the public half; a shell writes it down.
            words(&[
                "/bin/sh",
                "-c",
                &format!("exec /usr/bin/ssh-keygen -y -f {credential} > {SSH_HOST_KEY}.pub"),
            ]),
        ],
        // Restarted however it ended: sshd signs nothing without it.
        restart: Restart::Always,
        stopped: Stopped::AsAnSshAgent,
        environment: [(
            "SSH_AUTH_SOCK".to_owned(),
            SSH_HOST_KEY_AGENT_SOCKET.to_owned(),
        )]
        .into(),
        credentials: vec![(
            ED25519.to_owned(),
            (if kept { GIVE } else { MADE }).to_owned(),
        )],
        network: Network::Unix,
        private_devices: true,
        directories: systemd::Directories {
            runtime: vec![SSH_HOST_KEY_AGENT.to_owned()],
            ..systemd::Directories::default()
        },
        limits: Limits {
            memory: Some("64M".to_owned()),
            tasks: Some(8),
            files: Some(AGENT_FILES),
            unswapped: true,
            ..Limits::default()
        },
        // Once the key exists: opened from the TPM before `sysinit.target`
        // or made this boot, or -- where the vault keeps it -- held by the
        // keyring.
        after: if kept {
            vec!["atomos-keyring.service".to_owned(), KEYGEN.to_owned()]
        } else {
            vec![KEYGEN.to_owned()]
        },
        before: vec![UNIT.to_owned()],
        ..Service::new(
            SSH_HOST_KEY_AGENT,
            "Hold this machine's SSH host key, which sshd signs with and never holds",
        )
        .in_layer(Layer::Trust)
    };
    systemd::install(image, &agent)?;
    systemd::change(
        image,
        &Changed {
            unit: UNIT,
            slice: None,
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
            reloaded: &[],
        },
    )
}

/// The keyring's table of the host key: this module's part of the keyring's.
/// The host key agent is given the key the vault keeps, and the unit that
/// makes it may hand it over, once (Q-128).
fn keep_the_key(image: &mut Rootfs) -> Result<(), Error> {
    let table = format!(
        "# Written by atomos: the host key agent is given the host key the vault\n\
         # keeps, which the unit that makes it may hand over, once (Q-128).\n\
         give\t{SSH_HOST_KEY_AGENT}.service\t{ED25519}\t{ED25519}\n\
         keep\t{KEYGEN}\t{ED25519}\n"
    );
    image
        .write(TABLE, table.as_bytes(), 0o600)
        .map_err(|error| Error::tree(ID, "the table of the host key", error))
}

/// The host key of a machine whose vault keeps none, sealed to its TPM and
/// kept on the ESP it booted from, beside its machine ID (decision 0065).
///
/// Two units of atomos's own, each as root ([`Root::HostKey`]) with the TPM
/// alone of the devices, no socket and no capability:
///
/// - **One opens it**, at every boot PID 1 handed it on at: before
///   `sysinit.target`, the one moment the image's signed PCR policy opens
///   what is sealed to it (decision 0065), `systemd-creds` opens it into
///   `/etc/ssh`, under a name of its own first and then under the key's, so
///   that Debian's unit finds a key and makes none. It opens PID 1's copy,
///   [`SSH_HOST_KEY_HANDED`], never the ESP's file: the ESP is not signed,
///   `systemd-creds` opens a credential however the credential says it is
///   sealed, and PID 1 hands on only one sealed exactly as the other unit
///   seals it (`atomos_init::sealed_key`) -- one it refused, said on the
///   console, is never opened, and the machine makes a new key. One that
///   does not open -- another TPM, another Secure Boot state, a command
///   line from outside the image -- fails, said on the console, and the
///   machine makes a new key, which the other unit seals in its place.
/// - **The other seals one made at this boot**: once Debian's unit has made
///   it, which leaves the public half beside it and an opened key does not,
///   `systemd-creds` seals it to the image's policy key for PCR 11 and to
///   PCR 7 and PCR 12 by their values -- PCR 12 read as noughts first, and
///   the sealing refused where it is not -- under a name of its own on the
///   ESP, synced before it takes the sealed key's name, the key it replaces
///   set aside as `ssh/host.old`, the ESP synced again; the public half is
///   taken away. A machine with no TPM, or whose ESP is not mounted, fails
///   it at every boot, said on the console: its key lasts until it stops.
///
/// With them decision 0065's barrier, as the first units that open a sealed
/// secret bring it ([`systemd::hold_the_pcr_barrier`]). The host key agent
/// is given the key from `/etc/ssh`, as it is read there for the whole boot
/// (`docs/modules/ssh.md`).
fn seal_the_key(image: &mut Rootfs, step: &Step) -> Result<(), Error> {
    let name = format!("--name={ED25519}");
    let mut open = opening(&name);
    let mut seal = sealing(&name);
    let mut directory = directory_of_the_sealed_key();
    for unit in [&mut open, &mut seal, &mut directory] {
        unit.kind = Kind::Standing;
        unit.restart = Restart::Never;
        unit.user = User::Root(Root::HostKey);
        // Why a key is not kept leaves the machine as it is said.
        unit.standard_error = Output::JournalAndConsole;
        unit.limits.time = Some(SEALING_LIMIT.to_owned());
    }
    // The TPM for the two that reach it; the one that makes the directory
    // reaches no device.
    for unit in [&mut open, &mut seal] {
        unit.devices = vec![Device::Tpm];
        unit.groups = vec![systemd::TPM_GROUP.to_owned()];
    }
    systemd::install(image, &directory)?;
    systemd::install(image, &open)?;
    systemd::install(image, &seal)?;
    systemd::hold_the_pcr_barrier(image, step)
}

/// The unit that opens the sealed host key PID 1 handed on, named to
/// `systemd-creds` as `name`, before `sysinit.target` ([`seal_the_key`]).
/// Nothing for it to open where PID 1 handed none on: a first boot, or a
/// key it refused.
fn opening(name: &str) -> Service {
    let mut open = Service::new(
        SSH_HOST_KEY_OPEN,
        "Open this machine's SSH host key, which its TPM keeps",
    )
    .in_layer(Layer::Trust)
    .running(&[
        "/usr/bin/systemd-creds",
        "decrypt",
        name,
        &format!("--tpm2-signature={POLICY_SIGNATURE}"),
        SSH_HOST_KEY_HANDED,
        OPENED,
    ])
    .wanted_by("sysinit.target");
    open.start_after = vec![vec![
        "/usr/bin/mv".to_owned(),
        "-T".to_owned(),
        OPENED.to_owned(),
        MADE.to_owned(),
    ]];
    open.stop_after = vec![vec![
        "/usr/bin/rm".to_owned(),
        "-f".to_owned(),
        OPENED.to_owned(),
    ]];
    open.writable = vec!["/etc/ssh".to_owned()];
    open.early = true;
    // Before the moment the signed policy is signed for ends, which
    // `systemd-pcrphase-sysinit.service` ends after `sysinit.target`, and
    // before Debian's unit asks whether there is a key.
    open.after = std::iter::once("tpm2.target")
        .chain(EARLY_TPM_UNITS.iter().copied())
        .map(str::to_owned)
        .collect();
    open.before = vec!["sysinit.target".to_owned(), KEYGEN.to_owned()];
    open.conditions = vec![(
        "ConditionPathExists".to_owned(),
        Checked::Literal(SSH_HOST_KEY_HANDED.to_owned()),
    )];
    open
}

/// The unit that seals a host key made at this boot, named to
/// `systemd-creds` as `name` ([`seal_the_key`]).
fn sealing(name: &str) -> Service {
    let mut seal = Service::new(
        SSH_HOST_KEY_SEAL,
        "Seal this machine's SSH host key to its TPM, which keeps it",
    )
    .in_layer(Layer::Trust)
    .running(&[
        "/usr/bin/systemd-creds",
        "encrypt",
        name,
        "--with-key=tpm2-with-public-key",
        &format!("--tpm2-public-key={POLICY_KEY}"),
        "--tpm2-public-key-pcrs=11",
        "--tpm2-pcrs=7+12",
        MADE,
        SEALING,
    ])
    .wanted_by(UNIT);
    seal.start_before = vec![
        vec!["/bin/sh".to_owned(), "-c".to_owned(), unconfigured()],
        // What a sealing cut short left, which `systemd-creds` would not
        // write over.
        vec![
            "/usr/bin/rm".to_owned(),
            "-f".to_owned(),
            SEALING.to_owned(),
        ],
    ];
    seal.start_after = vec![
        // On the disk before it takes the sealed key's name: FAT renames
        // nothing atomically, and a rename cut short must find the new key
        // written.
        vec![
            "/usr/bin/sync".to_owned(),
            "-f".to_owned(),
            SEALING.to_owned(),
        ],
        // The key it replaces set aside, not lost: a key that did not open
        // for a passing reason is the machine's identity still, and an
        // administrator moves it back. Only the first: a key set aside is
        // never written over, so that opens that fail again and again keep
        // the machine's first identity; the administrator takes it away
        // where the change was real.
        vec!["/bin/sh".to_owned(), "-c".to_owned(), set_aside()],
        vec![
            "/usr/bin/mv".to_owned(),
            "-T".to_owned(),
            SEALING.to_owned(),
            SSH_HOST_KEY_SEALED.to_owned(),
        ],
        vec![
            "/usr/bin/sync".to_owned(),
            "-f".to_owned(),
            SSH_HOST_KEY_SEALED.to_owned(),
        ],
        vec!["/usr/bin/rm".to_owned(), format!("{MADE}.pub")],
    ];
    seal.writable = vec!["/etc/ssh".to_owned(), SSH_HOST_KEY_DIRECTORY.to_owned()];
    seal.after = vec![
        KEYGEN.to_owned(),
        "tpm2.target".to_owned(),
        format!("{SSH_HOST_KEY_DIRECTORY_UNIT}.service"),
    ];
    // Its directory there before its sandbox is: `ReadWritePaths=` names it.
    seal.requires = vec![format!("{SSH_HOST_KEY_DIRECTORY_UNIT}.service")];
    // A key made at this boot: Debian's unit writes its public half beside
    // it, and a key opened from the TPM has none.
    seal.conditions = vec![(
        "ConditionPathExists".to_owned(),
        Checked::Literal(format!("{MADE}.pub")),
    )];
    seal
}

/// The unit that makes [`SSH_HOST_KEY_DIRECTORY`] on an ESP that has none:
/// the one program that may write the ESP's atomos directory, and it runs
/// `mkdir` alone -- so that the unit that seals, which reads the key and
/// speaks to the TPM, writes that directory and nothing beside it, the
/// machine ID least of all. Once in a machine's life, as the ESP keeps it.
fn directory_of_the_sealed_key() -> Service {
    let mut directory = Service::new(
        SSH_HOST_KEY_DIRECTORY_UNIT,
        "Make the directory of the ESP this machine's sealed SSH host key is kept in",
    )
    .in_layer(Layer::Trust)
    .running(&["/usr/bin/mkdir", SSH_HOST_KEY_DIRECTORY]);
    directory.writable = vec![ESP_DIRECTORY.to_owned()];
    directory.conditions = vec![(
        "ConditionPathIsDirectory".to_owned(),
        Checked::Literal(format!("!{SSH_HOST_KEY_DIRECTORY}")),
    )];
    directory
}

/// How the sealing unit sets aside the sealed key a new one replaces: into
/// [`REPLACED`], where nothing is there yet -- the first key replaced is
/// kept, and the sealed key every later sealing replaces is written over.
fn set_aside() -> String {
    format!(
        "test ! -e {SSH_HOST_KEY_SEALED} || test -e {REPLACED} || /usr/bin/mv -T \
         {SSH_HOST_KEY_SEALED} {REPLACED}"
    )
}

/// What the unit that seals runs first: PCR 12 read as noughts, or nothing
/// sealed -- a key sealed to what configured this boot from outside the
/// image would open at such a boot alone (decision 0065). Said, with the
/// value, where it does not; and where the machine has no TPM.
fn unconfigured() -> String {
    systemd::unconfigured(
        "this machine has no TPM to seal its SSH host key to: the key lasts until it stops",
        "and the SSH host key is not sealed to it (decision 0065): it lasts until the machine \
         stops",
    )
}
