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
//!   credential directory, and on a machine without a pool the key in
//!   `/etc/ssh` as well (`docs/modules/ssh.md`). `sshd` is told the public half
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
//!   machine with no pool keeps nothing (Q-114), makes its key anew at every
//!   boot in `/etc/ssh`, and systemd reads it from there for the agent: one
//!   way of signing on every machine. Debian's unit runs under the baseline
//!   every unit of atomos's carries, by a drop-in as well.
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
    SSH_AUTHORISED_KEYS, SSH_CIPHERS, SSH_DIAGNOSTICS_PROGRAM, SSH_HOST_KEY, SSH_HOST_KEY_AGENT,
    SSH_HOST_KEY_AGENT_SOCKET, SSH_KEX, SSH_MACS, authorised_keys,
};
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
    self, Changed, Conditions, Daemon, Kind, Limits, Network, Restart, Service, Stopped,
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

/// What a step says of where its host key comes from, by whether the
/// machine keeps one: the server step's input, so that a machine that starts
/// keeping its key is built again.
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
            .with("principals", principals)
            .declared("ssh.users", Some(at(&ssh.users))),
        ];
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
        let Some(allowed) = step.inputs.get("users") else {
            let kept = step.inputs.get("host_key").map(String::as_str) == Some("kept in the vault");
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
/// for `sshd`; where the machine keeps it (Q-128), the same unit handing it
/// to the keyring, and the agent given it from there.
fn install_the_server(build: &mut Build<'_>, kept: bool) -> Result<(), Error> {
    apt::install(build, &Request::of([PACKAGE])?)?;
    make_the_key(build.image, kept)?;
    systemd::enable(build.image, KEYGEN, UNIT)?;
    hold_the_key(build.image, kept)?;
    if kept {
        keep_the_key(build.image)?;
    }
    systemd::enable(build.image, UNIT, "multi-user.target")?;
    // The way its administrators reach the machine: a version without it is
    // one nobody mends from afar (Q-383).
    systemd::boot_critical(build.image, UNIT)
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
/// the machine keeps the key, from where Debian's unit made it where the
/// machine does not -- in memory, and gone when the unit stops. The agent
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
        // Once the key exists: made this boot, or -- where the machine keeps
        // it -- held by the keyring.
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
    };
    systemd::install(image, &agent)?;
    systemd::change(
        image,
        &Changed {
            unit: UNIT,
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
