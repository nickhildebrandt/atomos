// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `ssh` block.
//!
//! This is the canonical case for section 23, and it is mostly negative.
//! Declaring that SSH answers on `private` says three things: that it answers
//! there, that it does **not** answer on any other declared network, and that
//! nobody outside the named accounts can log in. Only the first is visible in
//! the configuration; the other two are what an operator actually cares about.
//!
//! One more, for `keys: [generate]`: the private key never enters the image. That
//! claim is checked by looking, because a build that got it wrong would put the
//! same key on every machine made from this file.
//!
//! And the administrators' principals (decision 0096): where an administrator
//! holds `diagnostics` on the machine, its principal's keys are exactly theirs,
//! `sshd` reads them for that account alone and gives it no terminal, and its
//! one program says the state and refuses a command; where nobody does, `sshd`
//! lets nobody in as it -- an administrator whose scope is elsewhere included.

use atomos_vault::administrator::rights::Principal;

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::schema::firewall::Port;
use crate::schema::{Config, SECURITY_KEY};

/// The key exchange the machine's `sshd` offers: post-quantum hybrids alone
/// (the `ssh` module's page says why). One list for the module that writes it
/// and the claim that asks the running server for it.
pub const SSH_KEX: &str =
    "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com";

/// The ciphers it offers: AES in GCM alone.
pub const SSH_CIPHERS: &str = "aes256-gcm@openssh.com,aes128-gcm@openssh.com";

/// The MACs it offers, which an AEAD cipher never uses.
pub const SSH_MACS: &str = "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com";

/// The signatures a person's key signs in with: Ed25519, on a FIDO2
/// security key or not, each with its certificate -- no RSA, no ECDSA (the
/// owner's decisions of 2026-12-23 and 2026-12-24 01:20, Q-087). What the
/// machine's `sshd` accepts, and what its SSH client and the one `atomos ssh
/// trust` writes sign with towards the project's machines.
pub const SSH_PERSON_KEYS: &str = "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,\
                                   sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com";

/// The host keys a client of the project takes a machine of it by: its
/// certificate first, which the project's SSH host authority signed
/// (decision 0268), then the bare Ed25519 key, the one host key a machine
/// has (Q-128). A client given its list orders it no further, so the
/// certificate is named first.
pub const SSH_HOST_KEYS: &str = "ssh-ed25519-cert-v01@openssh.com,ssh-ed25519";

/// What a certificate authority's signature over a certificate may be, for
/// `sshd` and for the client: Ed25519's alone, the project's SSH host
/// authority's (decision 0268) and every authority atomos keeps -- no RSA.
pub const SSH_AUTHORITY_SIGNATURES: &str = "ssh-ed25519";

/// SFTP as every account is given it but those `ssh.users` names: `sshd`'s
/// own, refusing every request -- `-p` lists the requests it allows, and
/// `none` names none.
pub const SSH_SFTP_REFUSED: &str = "sftp internal-sftp -p none";

/// SFTP as the accounts `ssh.users` names are given it, in a `Match` block
/// of theirs: `sshd`'s own, whole.
pub const SSH_SFTP: &str = "sftp internal-sftp";

/// What a client of the project is told of the project's machines, each
/// setting as `ssh_config` says it, in a `Host` block of their names: taken
/// by their certificates alone -- a key the authority did not certify is
/// refused, never offered to be trusted, as OpenSSH's default `ask` would --
/// and Ed25519 alone, for a host key, an authority and a person's own key.
/// One list for the machine's own client and the one `atomos ssh trust`
/// writes.
pub const SSH_CLIENT_POLICY: &[(&str, &str)] = &[
    ("StrictHostKeyChecking", "yes"),
    ("HostKeyAlgorithms", SSH_HOST_KEYS),
    ("CASignatureAlgorithms", SSH_AUTHORITY_SIGNATURES),
    ("PubkeyAcceptedAlgorithms", SSH_PERSON_KEYS),
];

/// One directive of the SSH server's policy: as `sshd_config` says it, and
/// as `sshd -T` reports it once it has read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshDirective {
    /// Its keyword, as OpenSSH spells it: `MaxStartups`.
    pub keyword: &'static str,
    /// Its value, as written.
    pub value: &'static str,
    /// The line `sshd -T` prints of it where that is not the keyword in
    /// lower case and the value as written: a size or a time in its own
    /// units, a default spelt out.
    pub read_as: Option<&'static str>,
}

impl SshDirective {
    /// A directive `sshd -T` reports as written, its keyword in lower case.
    const fn same(keyword: &'static str, value: &'static str) -> Self {
        Self {
            keyword,
            value,
            read_as: None,
        }
    }

    /// A directive `sshd -T` reports as `read`.
    const fn read_as(keyword: &'static str, value: &'static str, read: &'static str) -> Self {
        Self {
            keyword,
            value,
            read_as: Some(read),
        }
    }

    /// The line `sshd -T` prints of it.
    #[must_use]
    pub fn reported(&self) -> String {
        self.read_as.map_or_else(
            || format!("{} {}", self.keyword.to_ascii_lowercase(), self.value),
            str::to_owned,
        )
    }
}

/// The configuration nobody gets to argue with: the SSH server's policy
/// (STD-SEC-57), which the ssh module writes into `sshd_config` and
/// `ssh:policy` holds the running server's own reading to.
///
/// Each line is a decision from the master prompt rather than a default worth
/// having: keys only, no root, no legacy, nothing forwarded. A field for any of
/// them would be a field for turning it off (§12). Cut to atomos (§12e) as the
/// module's page says, against CIS Debian 13 §5.1, ssh-audit's hardened
/// Debian 13 policy and the BSI's TR-02102-4: where a line follows one of them
/// it says which.
pub const SSH_POLICY: &[SshDirective] = &[
    // Keys, and only keys. `AuthenticationMethods` is the one that means it:
    // the others each close a door that PAM could otherwise open.
    SshDirective::same("PubkeyAuthentication", "yes"),
    SshDirective::same("AuthenticationMethods", "publickey"),
    SshDirective::same("PasswordAuthentication", "no"),
    SshDirective::same("KbdInteractiveAuthentication", "no"),
    SshDirective::same("PermitEmptyPasswords", "no"),
    // The doors other than keys, shut by name rather than by default: a
    // Kerberos ticket, a trusted host, a `.rhosts` file (CIS 5.1.9 to 5.1.11).
    SshDirective::same("GSSAPIAuthentication", "no"),
    SshDirective::same("HostbasedAuthentication", "no"),
    SshDirective::same("IgnoreRhosts", "yes"),
    // PAM's account and session halves still run for a key's login -- an
    // expired account stays out (CIS 5.1.23); `AuthenticationMethods` keeps
    // its authentication half closed.
    SshDirective::same("UsePAM", "yes"),
    // The one file the keys are in, which `users` writes: root's, in the
    // image, never the account's home -- which the person, a program of
    // theirs, or a filesystem mounted over it could add a key to, past every
    // check on them. OpenSSH's own default reads two in the home, the second
    // `authorized_keys2`, which nothing here writes and a copy could.
    SshDirective::same("AuthorizedKeysFile", SSH_AUTHORISED_KEYS),
    // Nothing is carried through this connection but the session itself. A
    // forwarded port is a way into a network for something that was only
    // allowed a shell.
    SshDirective::same("DisableForwarding", "yes"),
    SshDirective::same("AllowTcpForwarding", "no"),
    SshDirective::same("AllowAgentForwarding", "no"),
    SshDirective::same("AllowStreamLocalForwarding", "no"),
    SshDirective::same("GatewayPorts", "no"),
    SshDirective::same("PermitTunnel", "no"),
    SshDirective::same("X11Forwarding", "no"),
    // The environment a client brings is the client's, and a system that reads
    // it is a system somebody else configures.
    SshDirective::same("PermitUserEnvironment", "no"),
    // Written out rather than left to the distribution, because "whatever
    // this build of OpenSSH defaults to" is not a thing anybody can check.
    //
    // Key exchange that a quantum computer cannot read back later: ML-KEM and
    // NTRU Prime, each in a hybrid with X25519 -- ssh-audit's hardened Debian
    // 13 policy, CIS 5.1.13. Every OpenSSH since 8.5 (2021) has the second.
    SshDirective::same("KexAlgorithms", SSH_KEX),
    // AES in GCM, which carries its own MAC and which every processor atomos
    // runs on does in hardware: the BSI's two, and not ChaCha20-Poly1305, which
    // CIS 5.1.6 takes away for a client too old to have the strict key
    // exchange that answers the Terrapin attack.
    SshDirective::same("Ciphers", SSH_CIPHERS),
    // Never used beside an AEAD cipher; the BSI's, encrypt-then-MAC, for a
    // client that would otherwise find none.
    SshDirective::same("MACs", SSH_MACS),
    // The one host key there is (Q-128), and its certificate.
    SshDirective::same("HostKeyAlgorithms", SSH_HOST_KEYS),
    // New session keys after a gibibyte or an hour, whichever comes first
    // (BSI TR-02102-4, 3.3.1).
    SshDirective::read_as("RekeyLimit", "1G 1h", "rekeylimit 1073741824 3600"),
    // No compression: zlib in the server is more code a client can feed, and
    // on the networks a server sits on it costs more processor time than it
    // saves; ssh-audit warns of it.
    SshDirective::same("Compression", "no"),
    // A person signs in with Ed25519, on a security key or not, and with
    // nothing else (the owner, 2026-12-24 01:20): the check step refuses
    // any other key first, at its line.
    SshDirective::same("PubkeyAcceptedAlgorithms", SSH_PERSON_KEYS),
    // And a certificate's authority signs with Ed25519 alone.
    SshDirective::same("CASignatureAlgorithms", SSH_AUTHORITY_SIGNATURES),
    // A security key signs only when it is touched, whatever an
    // authorized_keys line could say: written out, because the guarantee is
    // the reason such a key is accepted (Q-087).
    SshDirective::same("PubkeyAuthOptions", "touch-required"),
    // SFTP, sshd's own (`internal-sftp`), which never starts a program
    // through the account's shell -- and by default answering every request
    // with a refusal (`-p none`: no request allowed): the accounts `ssh.users`
    // names are given the whole of it by a `Match` block of theirs, which
    // replaces this; an administrators' principal is not. Defined here
    // rather than only in that block: a `Match` block's `Subsystem` where the
    // main part defines none takes `sshd -T` and every session it matches
    // down (OpenSSH 10.0p2, SIGSEGV, measured 2026-12-24).
    SshDirective::same("Subsystem", SSH_SFTP_REFUSED),
    // A connection that is not a session yet costs the machine something, and
    // a machine on a network anybody can reach gets a lot of them.
    SshDirective::same("MaxAuthTries", "3"),
    SshDirective::same("LoginGraceTime", "20"),
    SshDirective::same("MaxSessions", "4"),
    // Ten connections that have not logged in, then one in three refused,
    // then all of them from sixty (CIS 5.1.19) -- and an address that keeps
    // failing is refused for a while, which OpenSSH does by default and is
    // said here so that it is checked (`PerSourcePenalties`, since 9.8).
    SshDirective::same("MaxStartups", "10:30:60"),
    SshDirective::read_as(
        "PerSourcePenalties",
        "yes",
        "persourcepenalties crash:90 authfail:5 noauth:1 grace-exceeded:10 \
             refuseconnection:10 max:600 min:15 max-sources4:65536 max-sources6:65536 \
             overflow:permissive overflow6:permissive",
    ),
    // Which key logged in, by its fingerprint, in the journal (CIS 5.1.15):
    // what an account that holds several keys was used with.
    SshDirective::same("LogLevel", "VERBOSE"),
    // A client that has gone away is disconnected rather than held open.
    SshDirective::same("ClientAliveInterval", "300"),
    SshDirective::same("ClientAliveCountMax", "2"),
];

/// The unit that holds the machine's SSH host key in an `ssh-agent` of its
/// own, and the name of its directory under `/run`: `sshd` signs through it
/// and never holds the key (OpenSSH's `HostKeyAgent`). One name for the
/// module that writes it and the claims that ask it.
pub const SSH_HOST_KEY_AGENT: &str = "atomos-ssh-host-key-agent";

/// Where the host key agent answers: the socket `sshd` is told of.
pub const SSH_HOST_KEY_AGENT_SOCKET: &str = "/run/atomos-ssh-host-key-agent/socket";

/// The host key `sshd` is told of: its public half lies beside the name, as
/// `<name>.pub`, and its private half not beside it -- the agent holds it. A name whose private half is absent is the form `sshd` reads
/// without a word; one that names the `.pub` file is read as a private key
/// first, and said as a failure to load at every start.
pub const SSH_HOST_KEY: &str = "/run/atomos-ssh-host-key-agent/ssh_host_ed25519_key";

/// Where `sshd` reads the keys that log in as an account, in its own words:
/// `%u`, the account's name, below a directory of root's in the image --
/// never the account's home. A key in the image is the one way in that
/// nobody adds to afterwards: not the person, not a program running as them,
/// and not whatever filesystem is mounted over their home, which a home that
/// outlives a start is (a mount, a pool's dataset, a home unlocked at login).
/// One setting for the module that writes it and the claims that ask it.
pub const SSH_AUTHORISED_KEYS: &str = "/etc/atomos/ssh/%u";

/// The file of [`SSH_AUTHORISED_KEYS`] that holds the keys of `account`: a
/// file of root's, `0640` in the account's own group, which `sshd` reads as
/// the account -- a person's, root's, and the diagnostics principal's
/// (decision 0096), whose file holds a line for each administrator who holds
/// `diagnostics` on the machine, named by the line's comment. One name for
/// the modules that write it and the claims that ask it.
#[must_use]
pub fn authorised_keys(account: &str) -> String {
    SSH_AUTHORISED_KEYS.replace("%u", account)
}

/// The directory of the ESP a machine whose vault keeps no host key keeps it
/// in, beside its machine ID and below it: one of its own, the one place on
/// the ESP the unit that seals the key may write -- never the machine ID
/// beside it.
pub const SSH_HOST_KEY_DIRECTORY: &str = "/efi/EFI/atomos/ssh";

/// Where a machine whose vault keeps no host key keeps it instead: in
/// [`SSH_HOST_KEY_DIRECTORY`], sealed to its TPM as a systemd credential
/// (decision 0065: the image's signed PCR policy for PCR 11, and PCR 7 and
/// PCR 12 by their values) -- an eight-and-three name, as the files beside
/// its directory have. One name for the module that seals and opens it and
/// the claim that asks for it.
pub const SSH_HOST_KEY_SEALED: &str = "/efi/EFI/atomos/ssh/host.tpm";

/// Where PID 1 hands [`SSH_HOST_KEY_SEALED`] on to be opened: a copy of
/// what it read, there only where the key is sealed exactly as atomos seals
/// it -- the ESP is not signed, and `systemd-creds` opens a credential
/// however it says it is sealed (`atomos_init::sealed_key`). The one file
/// the unit that opens the key opens.
pub const SSH_HOST_KEY_HANDED: &str = "/run/atomos-init/ssh-host-key.tpm";

/// Where PID 1 leaves why it refused [`SSH_HOST_KEY_SEALED`], one line,
/// for the claim to say.
pub const SSH_HOST_KEY_REFUSED: &str = "/run/atomos-init/ssh-host-key-refused";

/// Where PID 1 leaves that the ESP kept no sealed host key as the machine
/// booted: a first boot, the one boot whose key made at this boot the claim
/// takes for the machine's.
pub const SSH_HOST_KEY_NONE: &str = "/run/atomos-init/ssh-host-key-none";

/// The unit that opens the sealed host key before `sysinit.target`, where
/// the signed PCR policy still opens what is sealed to it.
pub const SSH_HOST_KEY_OPEN: &str = "atomos-ssh-host-key-open";

/// The unit that seals a host key made at this boot to the TPM.
pub const SSH_HOST_KEY_SEAL: &str = "atomos-ssh-host-key-seal";

/// The diagnostics principal's one program, and its account's shell: says
/// the machine's state and changes nothing.
pub const SSH_DIAGNOSTICS_PROGRAM: &str = "/usr/lib/atomos/diagnose";

/// Where a machine's host certificate lies (decision 0268): the project's
/// SSH host authority's signature over its host key, for its names, which
/// `sshd` shows a client in place of the bare key (`HostCertificate`).
/// Outside `/etc/ssh`, whose `ssh_host_*` the package facility takes out of
/// every image as made for one machine, and outside `/etc/atomos/ssh`, whose
/// every file is an account's keys.
pub const SSH_HOST_CERTIFICATE: &str = "/etc/atomos/ssh-host-certificate.pub";

/// The host keys the project revoked, as OpenSSH's key revocation list
/// (decision 0268): what the machine's SSH client holds every host key to
/// (`RevokedHostKeys`).
pub const SSH_REVOKED_HOSTS: &str = "/etc/atomos/ssh-revoked-hosts.krl";

/// The machine's own `known_hosts` for every account, OpenSSH's global one:
/// the project's authority, trusted for the project's names.
pub const SSH_KNOWN_HOSTS: &str = "/etc/ssh/ssh_known_hosts";

/// The SSH client's settings atomos writes: in the directory Debian's
/// `ssh_config` includes first, so what it says wins.
pub const SSH_CLIENT_CONFIGURATION: &str = "/etc/ssh/ssh_config.d/10-atomos.conf";

/// The port SSH answers on. Not configurable: a non-standard port is
/// obscurity, and the firewall already decides who may reach it.
const SSH_PORT: u16 = 22;

/// Reachability, access, and the absence of both where they were not declared.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(ssh) = &config.ssh else {
        // SSH is off. That is itself a claim, and the strongest one here: if
        // nothing declared it, nothing may answer on 22 from anywhere.
        return config
            .networks
            .iter()
            .map(|network| Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("ssh:closed/{}", network.name.value),
                level: Level::Four,
                origin: Origin::defaulted("ssh"),
                check: Check::PortNotReachableFrom {
                    network: network.name.value.clone(),
                    on: network.name.value.clone(),
                    port: Port::tcp(SSH_PORT),
                },
            })
            .collect();
    };

    let mut out = reachability(config, ssh);
    out.extend(access(config, ssh));
    out.push(root(ssh));
    out.extend(host_key(config));
    out.extend(certified(config));
    out.push(policy());
    out.extend(principals(config));
    out
}

/// What the image claims of the project's SSH host authority (decision
/// 0268), where it trusts one: the machine taken by its certificate, or --
/// its key not certified yet -- refused; and every key the project revoked
/// refused.
fn certified(config: &Config) -> Vec<Expectation> {
    let hosts = &config.ssh_hosts;
    let mut out = Vec::new();
    if hosts.authority.is_none() {
        return out;
    }
    if let Some(name) = hosts.principals.last() {
        out.push(if hosts.certificate.is_some() {
            taken(name, hosts.recorded_at)
        } else {
            refused_uncertified(name)
        });
    }
    if !hosts.revoked.is_empty() {
        out.push(revoked(config));
    }
    out
}

/// The machine's own SSH client, trusting nothing but the project's
/// authority -- `ssh_known_hosts` -- and holding the revocation list, asked
/// to take the machine as `name` on its loopback address, `ssh -v`'s words
/// in `$said`: the login after is refused, and does not matter. One refusal
/// is below the penalty `sshd` holds an address to (`PerSourcePenalties`:
/// none before 15 seconds of them, measured).
fn asked_as(name: &str) -> String {
    format!(
        "said=$(ssh -v -F none -o BatchMode=yes -o StrictHostKeyChecking=yes \
         -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile={SSH_KNOWN_HOSTS} \
         -o RevokedHostKeys={SSH_REVOKED_HOSTS} -o HostKeyAlias={name} \
         -o IdentityAgent=none -o IdentityFile=/dev/null \
         -o ConnectTimeout=10 -l atomos-claim 127.0.0.1 true 2>&1)"
    )
}

/// What `ssh -v` says once it took a host by its certificate.
const TAKEN: &str = "is known and matches the ED25519-CERT host certificate";

/// Where the image carries the machine's host certificate: `sshd` shows
/// it, and the machine's own client takes the machine by it, for its last
/// name, without being asked. Broken by setting the certificate aside and
/// restarting `sshd`, which then shows the bare key, which the client
/// refuses.
fn taken(name: &str, recorded_at: Option<u64>) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mv {SSH_HOST_CERTIFICATE} {SSH_HOST_CERTIFICATE}.aside && systemctl restart \
                 ssh.service"
            ),
            mends: format!(
                "mv {SSH_HOST_CERTIFICATE}.aside {SSH_HOST_CERTIFICATE} && systemctl restart \
                 ssh.service"
            ),
        },
        id: "ssh:host_certified".to_owned(),
        level: Level::Three,
        origin: Origin::in_the_project("host_keys.key", recorded_at),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "{}; case $said in *'{TAKEN}'*) exit 0 ;; esac; \
                     echo \"the machine's own client did not take it by its certificate \
                     for {name}: $said\" >&2; exit 1",
                    asked_as(name)
                ),
            ],
        },
    }
}

/// Where the project recorded no key of the machine's, so that its image
/// carries no certificate: the machine's own client, trusting the
/// authority alone, refuses it -- as every client of the project's does,
/// never asking whether to trust the key. Broken by trusting the machine's
/// bare key by its name, as a client asked would, and mended by taking the
/// line out again.
fn refused_uncertified(name: &str) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "ssh-keyscan -t ed25519 127.0.0.1 2>/dev/null | sed 's/^127.0.0.1 /{name} /' \
                 >> {SSH_KNOWN_HOSTS}"
            ),
            mends: format!("sed -i '/^{name} ssh-ed25519 /d' {SSH_KNOWN_HOSTS}"),
        },
        id: "ssh:host_uncertified_refused".to_owned(),
        level: Level::Three,
        origin: Origin::in_the_project("host_keys.machine", None),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "{}; case $said in *'{TAKEN}'*|*'matches the ED25519 host key'*) ;; \
                     *'Host key verification failed'*) exit 0 ;; esac; \
                     echo \"the machine's own client did not refuse its uncertified key \
                     for {name}: $said\" >&2; exit 1",
                    asked_as(name)
                ),
            ],
        },
    }
}

/// Every key the project revoked, refused by the revocation list the
/// machine's client reads -- certificate and all, OpenSSH's `ssh-keygen
/// -Q` says. Broken by setting the list aside, which leaves nothing to say
/// any key is revoked.
fn revoked(config: &Config) -> Expectation {
    let keys = config
        .ssh_hosts
        .revoked
        .iter()
        .map(|key| format!("'{key}'"))
        .collect::<Vec<_>>()
        .join(" ");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mv {SSH_REVOKED_HOSTS} {SSH_REVOKED_HOSTS}.aside"),
            mends: format!("mv {SSH_REVOKED_HOSTS}.aside {SSH_REVOKED_HOSTS}"),
        },
        id: "ssh:hosts_revoked".to_owned(),
        level: Level::Two,
        origin: Origin::in_the_project("revoked_host_keys", config.ssh_hosts.revoked_at),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "for key in {keys}; do \
                     said=$(printf '%s\\n' \"$key\" | ssh-keygen -Q -f {SSH_REVOKED_HOSTS} \
                     /dev/stdin 2>&1); case $said in *': REVOKED') ;; \
                     *) echo \"not refused as revoked: $key: $said\" >&2; exit 1 ;; esac; \
                     done"
                ),
            ],
        },
    }
}

/// The diagnostics principal (decision 0096), where an administrator holds
/// its right on this machine: its keys exactly theirs, read by `sshd` for its
/// account alone, without a terminal; its program saying the machine's state
/// as the account, and refusing a command. Where nobody holds it here --
/// whatever they hold elsewhere -- `sshd` allows nobody in as it.
fn principals(config: &Config) -> Vec<Expectation> {
    let principal = Principal::Diagnostics;
    let account = principal.account();
    let holding = config.principal(principal);
    let (Some(first), Some(keys)) = (holding.first(), config.principal_keys(principal)) else {
        return vec![Expectation {
            breaker: first_said(&format!("AllowUsers {account}\n")),
            id: format!("ssh:principal_refused/{account}"),
            level: Level::Two,
            origin: Origin::defaulted("administrators"),
            check: Check::CommandSucceeds {
                argv: allows(account, false),
            },
        }];
    };
    let origin = Origin::in_the_project("administrators.rights", Some(first.defined.line));
    vec![
        Expectation {
            // A key nobody holds the right with, added at the end.
            breaker: Breaker::OfItsKind,
            id: format!("ssh:principal_keys/{account}"),
            level: Level::One,
            origin: origin.clone(),
            check: Check::FileEquals {
                path: authorised_keys(account),
                content: keys.trim().to_owned(),
            },
        },
        Expectation {
            // A file of keys in the account's home read first, where anybody
            // able to write there would log in: what the `Match` block may
            // never say. Nor may it give the principal SFTP: `sshd`'s own
            // would read and write files as the account past its one
            // program, so every request of it is refused.
            breaker: first_said(&format!(
                "Match User {account}\nAuthorizedKeysFile .ssh/authorized_keys\n"
            )),
            id: format!("ssh:principal/{account}"),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "read=$(sshd -T -C user={account}) && \
                         printf '%s\\n' \"$read\" | grep -qx 'allowusers {account}' && \
                         printf '%s\\n' \"$read\" | \
                         grep -qx 'authorizedkeysfile {SSH_AUTHORISED_KEYS}' && \
                         printf '%s\\n' \"$read\" | grep -qx 'permittty no' && \
                         printf '%s\\n' \"$read\" | grep -qx 'disableforwarding yes' && \
                         printf '%s\\n' \"$read\" | grep -qx 'subsystem {SSH_SFTP_REFUSED}'"
                    ),
                ],
            },
        },
        Expectation {
            // A shell where the program was: the command a client asks
            // for runs.
            breaker: Breaker::Commands {
                breaks: format!("mount --bind /bin/sh {SSH_DIAGNOSTICS_PROGRAM}"),
                mends: format!("umount {SSH_DIAGNOSTICS_PROGRAM}"),
            },
            id: format!("ssh:principal_program/{account}"),
            level: Level::Two,
            origin,
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "getent passwd {account} | grep -q ':{SSH_DIAGNOSTICS_PROGRAM}$' && \
                         runuser -u {account} -- {SSH_DIAGNOSTICS_PROGRAM} | grep -q '^machine ' \
                         && {{ runuser -u {account} -- {SSH_DIAGNOSTICS_PROGRAM} -c true \
                         >/dev/null 2>&1; test $? -eq 2; }}"
                    ),
                ],
            },
        },
    ]
}

/// Root, as `sshd` reads its configuration for root: by key alone where
/// `ssh.users` names it (Q-178) -- `prohibit-password`, which `sshd -T`
/// prints by its older name -- and not at all where it does not.
fn root(ssh: &crate::schema::Ssh) -> Expectation {
    let granted = ssh
        .users
        .value
        .iter()
        .find(|granted| granted.user.value == "root");
    let (id, read, origin) = match granted {
        Some(root) => (
            "ssh:root_by_key_only",
            "without-password",
            Origin::declared("ssh.users.user", root.user.defined.line()),
        ),
        None => ("ssh:root_refused", "no", Origin::defaulted("ssh")),
    };
    Expectation {
        breaker: first_said("PermitRootLogin yes\n"),
        id: id.to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!("sshd -T -C user=root | grep -qx 'permitrootlogin {read}'"),
            ],
        },
    }
}

/// The server reads its policy as it was written: every line of
/// [`SSH_POLICY`] in its own reading, `sshd -T` -- the key exchanges,
/// ciphers and MACs it offers and nothing else among them, keys alone, no
/// forwarding, the limits on connections that have not logged in.
///
/// Verifies: STD-SEC-57
/// Class: P.
fn policy() -> Expectation {
    let lines: Vec<String> = SSH_POLICY
        .iter()
        .map(|directive| super::quoted(&directive.reported()))
        .collect();
    Expectation {
        breaker: first_said(
            "KexAlgorithms curve25519-sha256\nCiphers aes128-ctr\nMACs hmac-sha2-256\n\
             MaxStartups 100\n",
        ),
        id: "ssh:policy".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("ssh"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "read=$(sshd -T) && for line in {}; do printf '%s\\n' \"$read\" | \
                     grep -qxF -- \"$line\" || {{ echo \"sshd -T does not say: $line\"; exit 1; }}; \
                     done",
                    lines.join(" ")
                ),
            ],
        },
    }
}

/// The host key agent's unit.
fn agent_unit() -> String {
    format!("{SSH_HOST_KEY_AGENT}.service")
}

/// The host key `sshd` answers with: Ed25519 alone, as whatever a machine
/// makes is as strong as it can be (Q-128) -- held by the host key agent,
/// which `sshd` asks to sign and never holds it itself; given to the agent by
/// the keyring from the vault's runtime half where the machine keeps one,
/// with no host key left in `/etc/ssh`, and sealed to the TPM, on the ESP,
/// where no vault keeps it.
fn host_key(config: &Config) -> Vec<Expectation> {
    let agent = agent_unit();
    let mut out = vec![
        Expectation {
            // A second host key, which sshd answers with as well.
            breaker: first_said("HostKey /etc/ssh/ssh_host_rsa_key\n"),
            id: "ssh:host_key_ed25519".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("ssh"),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "sshd -T | awk '$1 == \"hostkey\" {{ n++; k = $2 }} \
                         $1 == \"hostkeyagent\" {{ a = $2 }} \
                         END {{ exit !(n == 1 && k == \"{SSH_HOST_KEY}\" && \
                         a == \"{SSH_HOST_KEY_AGENT_SOCKET}\") }}'"
                    ),
                ],
            },
        },
        Expectation {
            // The agent stopped, sshd left running: it has nothing to sign
            // with, and a client is shown no key. Started again, with sshd
            // in case the stop took it along.
            breaker: Breaker::Commands {
                breaks: format!("systemctl stop --job-mode=ignore-dependencies {agent}"),
                mends: format!("systemctl start {agent} ssh.service"),
            },
            id: "ssh:host_key_agent".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("ssh"),
            check: Check::CommandSucceeds {
                argv: vec!["sh".to_owned(), "-c".to_owned(), signed_by_the_agent()],
            },
        },
        Expectation {
            // sshd given a credential after all, by a drop-in that lasts
            // until the machine starts again, and started on it.
            breaker: Breaker::Commands {
                breaks: format!(
                    "mkdir -p {BREAKER_DROP_INS} && \
                     printf '[Service]\\nSetCredential=withheld:x\\n' \
                     > {BREAKER_DROP_INS}/99-atomos-breaker.conf && \
                     systemctl daemon-reload && systemctl restart ssh.service"
                ),
                mends: format!(
                    "rm {BREAKER_DROP_INS}/99-atomos-breaker.conf && \
                     rmdir --ignore-fail-on-non-empty {BREAKER_DROP_INS} && \
                     systemctl daemon-reload && systemctl restart ssh.service"
                ),
            },
            id: "ssh:host_key_withheld".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("ssh"),
            check: Check::CommandSucceeds {
                argv: vec!["sh".to_owned(), "-c".to_owned(), withheld_from_sshd()],
            },
        },
    ];
    if let (true, Some(vault)) = (config.runtime_vault_pool().is_some(), &config.vault) {
        out.push(Expectation {
            // A host key left in /etc/ssh after all.
            breaker: Breaker::Commands {
                breaks: "touch /etc/ssh/ssh_host_rsa_key".to_owned(),
                mends: "rm /etc/ssh/ssh_host_rsa_key".to_owned(),
            },
            id: "ssh:host_key_kept".to_owned(),
            level: Level::Three,
            origin: Origin::declared("vault.unlock", vault.value.unlock.defined.line()),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "test -s /run/credentials/{agent}/ssh_host_ed25519_key && \
                         set -- /etc/ssh/ssh_host_*_key && test ! -e \"$1\""
                    ),
                ],
            },
        });
    } else {
        out.extend(sealed_to_its_tpm());
    }
    out
}

/// What a machine whose vault keeps no host key claims of the key its TPM
/// keeps (decision 0065): that this boot's key is the sealed one, and that
/// the moment the image's signed PCR policy opens it in is over.
fn sealed_to_its_tpm() -> [Expectation; 2] {
    [
        Expectation {
            // The sealed key set aside: the ESP no longer keeps it.
            breaker: Breaker::Commands {
                breaks: format!("mv {SSH_HOST_KEY_SEALED} {SSH_HOST_KEY_SEALED}.aside"),
                mends: format!("mv {SSH_HOST_KEY_SEALED}.aside {SSH_HOST_KEY_SEALED}"),
            },
            id: "ssh:host_key_sealed".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("ssh"),
            check: Check::CommandSucceeds {
                argv: vec!["sh".to_owned(), "-c".to_owned(), sealed_to_the_tpm()],
            },
        },
        moment_closed_claim("ssh:sealed_moment_closed", Origin::defaulted("ssh")),
    ]
}

/// The claim `id` that the moment the image's signed PCR policy opens what
/// is sealed to it is over by the time the claims are asked
/// ([`moment_closed`], decision 0065): one for every machine whose units
/// open a sealed secret -- the SSH host key's, the vault's -- asked once.
pub(super) fn moment_closed_claim(id: &str, origin: Origin) -> Expectation {
    Expectation {
        // The barrier's halt taken back by a drop-in under `/run`, which
        // systemd reads after the image's: the machine would run on where
        // the moment stayed open.
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p {BARRIER_BREAKER_DROP_INS} && \
                 printf '[Unit]\\nFailureAction=none\\n' \
                 > {BARRIER_BREAKER_DROP_INS}/99-atomos-breaker.conf && \
                 systemctl daemon-reload"
            ),
            mends: format!(
                "rm {BARRIER_BREAKER_DROP_INS}/99-atomos-breaker.conf && \
                 rmdir --ignore-fail-on-non-empty {BARRIER_BREAKER_DROP_INS} && \
                 systemctl daemon-reload"
            ),
        },
        id: id.to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), moment_closed()],
        },
    }
}

/// What systemd records of every measurement it makes into a PCR, one JSON
/// record each: among them the phase `sysinit`, by
/// `systemd-pcrphase-sysinit.service`, into PCR 11.
const MEASURED: &str = "/run/log/systemd/tpm2-measure.log";

/// The unit that ends the moment the image's signed PCR policy opens what
/// is sealed to it, by measuring `sysinit` into PCR 11 (decision 0065).
pub const PCR_BARRIER: &str = "systemd-pcrphase-sysinit.service";

/// Where a breaker lays a drop-in over [`PCR_BARRIER`]: under `/run`, so
/// that one it left would go with the boot.
const BARRIER_BREAKER_DROP_INS: &str = "/run/systemd/system/systemd-pcrphase-sysinit.service.d";

/// Whether the moment that opens what is sealed to the image's signed PCR
/// policy has ended by the time the claims are asked, and is held to
/// (decision 0065): systemd's manager took the barrier -- `FailureAction`
/// `halt` and `network-pre.target` after it, as it says of the unit, drop-ins
/// and all -- PCR 11 measured on past the value the policy signed -- `sysinit`
/// among systemd's measurements -- and PCR 12 noughts, as an atomos boot
/// leaves it and as the host key was sealed to it. Each reason said where it
/// has not.
fn moment_closed() -> String {
    format!(
        "said=; action=$(systemctl show -P FailureAction {PCR_BARRIER}); \
         test \"$action\" = halt || said=\" {PCR_BARRIER} does not stop the machine where it \
         fails (FailureAction=$action);\"; \
         case \" $(systemctl show -P Before {PCR_BARRIER}) \" in *' network-pre.target '*) ;; \
         *) said=\"$said {PCR_BARRIER} is not ordered before network-pre.target;\";; esac; \
         grep -qs '\"string\":\"sysinit\"' {MEASURED} || said=\"$said PCR 11 was not \
         measured on past the signed policy ({PCR_BARRIER}: $(systemctl show -P Result \
         {PCR_BARRIER})), so what is sealed to it still opens;\"; \
         pcr=$(cat /sys/class/tpm/tpm0/pcr-sha256/12 2>/dev/null); \
         case \"$pcr\" in ''|*[!0]*) said=\"$said PCR 12 holds ${{pcr:-nothing readable}}, \
         not noughts;\";; esac; \
         test -z \"$said\" || {{ echo \"the moment that opens sealed secrets is not over:$said\"; \
         exit 1; }}"
    )
}

/// Whether the host key this boot answers with is the one the TPM keeps: its
/// sealed copy on the ESP, and this boot's key opened from it before
/// `sysinit.target` -- or, on the first boot, where PID 1 found nothing
/// sealed on the ESP and said so, made and sealed at this boot. A boot PID
/// 1 said nothing of the key at -- none handed on, none refused, none
/// missing -- is no first boot: its new key is said too.
/// A sealed key that did not open, or that PID 1 refused as not sealed as
/// atomos seals it, is a machine answering with another key than the one it
/// had, which is what this claim is for: said, with how the opening unit
/// ended or why the key was refused, until a boot opens the key sealed in
/// its place. Each reason said.
fn sealed_to_the_tpm() -> String {
    let open = format!("{SSH_HOST_KEY_OPEN}.service");
    let seal = format!("{SSH_HOST_KEY_SEAL}.service");
    format!(
        "said=; mountpoint -q /efi || said=\" no ESP is mounted at /efi;\"; \
         test -s {SSH_HOST_KEY_SEALED} || said=\"$said no host key is sealed at \
         {SSH_HOST_KEY_SEALED};\"; \
         if test -e {SSH_HOST_KEY_REFUSED}; then \
         said=\"$said the key sealed before was refused before it was opened, as $(cat \
         {SSH_HOST_KEY_REFUSED}), so this boot answers with another;\"; \
         elif systemctl is-active -q {open}; then :; \
         elif test \"$(systemctl show -P ConditionResult {open})\" = yes; then \
         said=\"$said the key sealed before did not open ($(systemctl show -P Result \
         {open})), so this boot answers with another;\"; \
         elif test ! -e {SSH_HOST_KEY_NONE}; then \
         said=\"$said atomos-init neither handed the sealed key on, nor refused it, nor found \
         none (its console line says why), so this boot answers with another;\"; \
         elif ! systemctl is-active -q {seal}; then \
         said=\"$said the first key this machine made was not sealed ($(systemctl show -P \
         Result {seal}));\"; fi; \
         test -z \"$said\" || {{ echo \"the host key is not the one the TPM keeps:$said\"; \
         exit 1; }}"
    )
}

/// Where a breaker lays a drop-in over `ssh.service`: under `/run`, so that
/// one it left would go with the boot.
const BREAKER_DROP_INS: &str = "/run/systemd/system/ssh.service.d";

/// The directives by which systemd gives a unit a credential, as its manager
/// says them of a unit over the bus (systemd 257): each a list, empty for a
/// unit given nothing by it.
const CREDENTIAL_PROPERTIES: [&str; 6] = [
    "LoadCredential",
    "LoadCredentialEncrypted",
    "SetCredential",
    "SetCredentialEncrypted",
    "ImportCredential",
    "ImportCredentialEx",
];

/// Whether `sshd` holds no host key of its own: systemd's manager says of
/// `ssh.service` that no directive gives it a credential -- by the bus, which
/// is what systemd took in, drop-ins and all, rather than its unit's text --
/// its credential directory holds nothing, and no private half lies beside
/// the name `sshd` is told. Where it is not so, each reason is said, by the
/// names alone: never a credential's value.
fn withheld_from_sshd() -> String {
    format!(
        "said=; for p in {properties}; do \
         n=$(busctl get-property org.freedesktop.systemd1 \
         /org/freedesktop/systemd1/unit/ssh_2eservice org.freedesktop.systemd1.Service \"$p\" \
         2>/dev/null | cut -d' ' -f2); \
         test \"$n\" = 0 || said=\"$said ssh.service is given credentials by $p;\"; done; \
         held=$(echo $(ls -A /run/credentials/ssh.service 2>/dev/null)); \
         test -z \"$held\" || said=\"$said ssh.service's credential directory holds $held;\"; \
         test ! -e {SSH_HOST_KEY} || \
         said=\"$said a private key lies where sshd is told its host key;\"; \
         test -z \"$said\" || {{ echo \"sshd would hold a key:$said\"; exit 1; }}",
        properties = CREDENTIAL_PROPERTIES.join(" ")
    )
}

/// Whether `sshd` signs with the key the agent holds: the agent holds the
/// one key `sshd` names, and a client asking the server is shown it -- which
/// it is only with the server's signature by it. Where it is not so, what
/// the client heard, what `sshd` is told and what the agent answers are said.
fn signed_by_the_agent() -> String {
    format!(
        "named=$(awk '{{ print $1, $2 }}' {SSH_HOST_KEY}.pub 2>/dev/null); \
         held=$(SSH_AUTH_SOCK={SSH_HOST_KEY_AGENT_SOCKET} ssh-add -L 2>&1); \
         heard=$(ssh-keyscan -T 10 -t ed25519 127.0.0.1 2>&1); \
         seen=$(printf '%s\\n' \"$heard\" | awk '$2 == \"ssh-ed25519\" {{ print $2, $3 }}'); \
         if test -n \"$named\" && test \"$seen\" = \"$named\" && \
         test \"$(printf '%s\\n' \"$held\" | awk '{{ print $1, $2 }}')\" = \"$named\"; then \
         exit 0; fi; \
         echo \"a client was shown ${{seen:-no host key}} ($heard); sshd is told \
         ${{named:-no public half}}, and the agent it asks to sign answers: $held\"; exit 1"
    )
}

/// Where SSH answers, and -- at greater length -- where it does not.
fn reachability(config: &Config, ssh: &crate::schema::Ssh) -> Vec<Expectation> {
    let mut out = Vec::new();

    for wanted in &ssh.reachable_from.value {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("ssh:reachable/{}", wanted.value),
            level: Level::Four,
            origin: Origin::declared("ssh.reachable_from", wanted.defined.line()),
            check: Check::PortReachableFrom {
                network: wanted.value.clone(),
                on: wanted.value.clone(),
                port: Port::tcp(SSH_PORT),
            },
        });
        // And what it answers there holds up to an auditor of SSH servers:
        // the algorithms the cut chose (§12e), as a client is offered them.
        out.push(Expectation {
            // What it offers a client is what it read when it started.
            breaker: audit_broken(),
            id: format!("ssh:audited/{}", wanted.value),
            level: Level::Four,
            origin: Origin::declared("ssh.reachable_from", wanted.defined.line()),
            check: Check::SshAudited {
                network: wanted.value.clone(),
                on: wanted.value.clone(),
            },
        });
    }

    // Every declared network that was *not* named. This is the half that turns
    // "reachable from private" into a statement with content.
    let unnamed = Origin::written(
        "ssh.reachable_from",
        ssh.reachable_from
            .value
            .first()
            .map(|first| first.defined.line()),
    );
    for network in &config.networks {
        if ssh
            .reachable_from
            .value
            .iter()
            .any(|w| w.value == network.name.value)
        {
            continue;
        }
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("ssh:unreachable/{}", network.name.value),
            level: Level::Four,
            // The list that left it out is what makes it closed.
            origin: unnamed.clone(),
            check: Check::PortNotReachableFrom {
                network: network.name.value.clone(),
                on: network.name.value.clone(),
                port: Port::tcp(SSH_PORT),
            },
        });
    }

    out
}

/// Who may log in, who may not, and what the key material left behind.
fn access(config: &Config, ssh: &crate::schema::Ssh) -> Vec<Expectation> {
    let mut out = Vec::new();

    for granted in &ssh.users.value {
        let name = &granted.user.value;
        // sshd's own reading, and the account's line exactly: `AllowUsers
        // bob` is in `AllowUsers bobby`.
        out.push(Expectation {
            breaker: set_aside(),
            id: format!("ssh:allowed/{name}"),
            level: Level::Two,
            origin: Origin::declared("ssh.users.user", granted.user.defined.line()),
            check: Check::CommandSucceeds {
                argv: allows(name, true),
            },
        });

        out.extend(declared_keys(granted));

        // A security key is accepted, and only touched: sshd's own reading of
        // both, for an account that has one.
        if let Some(key) = granted
            .declared()
            .find(|key| key.value.trim_start().starts_with(SECURITY_KEY))
        {
            out.push(Expectation {
                breaker: set_aside(),
                id: format!("ssh:security_key/{name}"),
                level: Level::Two,
                origin: Origin::declared("ssh.users.keys", key.defined.line()),
                check: Check::CommandSucceeds {
                    argv: vec![
                        "sh".to_owned(),
                        "-c".to_owned(),
                        format!(
                            "read=$(sshd -T -C user={name}) && printf '%s\\n' \"$read\" | \
                             grep -qx 'pubkeyacceptedalgorithms .*{SECURITY_KEY}.*' && printf \
                             '%s\\n' \"$read\" | grep -qx 'pubkeyauthoptions touch-required'"
                        ),
                    ],
                },
            });
        }

        if granted.generates() {
            let authorised = authorised_keys(name);
            out.push(Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("ssh:generated_key/{name}"),
                level: Level::One,
                origin: Origin::declared("ssh.users.keys", granted.keys.defined.line()),
                check: Check::FileContains {
                    path: authorised.clone(),
                    needle: "ssh-ed25519 ".to_owned(),
                },
            });
            // And the key logs in, as the operator logs in with it: from a
            // network SSH answers on, by the prober, with the private half
            // the build kept in the keys directory (Q-159).
            // The first network it answers on: one is enough to log in from,
            // and the check refuses a block that names none.
            for network in ssh.reachable_from.value.iter().take(1) {
                out.push(Expectation {
                    breaker: Breaker::Commands {
                        breaks: format!("mv {authorised} {authorised}.broken"),
                        mends: format!("mv {authorised}.broken {authorised}"),
                    },
                    id: format!("ssh:logs_in/{name}"),
                    level: Level::Four,
                    origin: Origin::declared("ssh.users.keys", granted.keys.defined.line()),
                    check: Check::LogsIn {
                        network: network.value.clone(),
                        account: name.clone(),
                    },
                });
            }
        }
    }

    // Accounts that exist and were not granted access must not be able to log
    // in. Without this, adding an account quietly adds a way in.
    let left_out = Origin::written(
        "ssh.users",
        ssh.users
            .value
            .first()
            .map(|first| first.user.defined.line()),
    );
    for account in &config.users {
        if ssh
            .users
            .value
            .iter()
            .any(|u| u.user.value == account.name.value)
        {
            continue;
        }
        out.push(Expectation {
            breaker: first_said(&format!("AllowUsers {}\n", account.name.value)),
            id: format!("ssh:denied/{}", account.name.value),
            // sshd's own reading of its configuration for that account.
            level: Level::Two,
            origin: left_out.clone(),
            check: Check::CommandSucceeds {
                argv: allows(&account.name.value, false),
            },
        });
    }

    // A generated pair means a private key existed on the build machine, and the
    // claim that none of it reached the image is `hardening:no_private_keys` --
    // asked of every image rather than only of this one, because a key in an
    // image is the same fault whoever put it there.

    out
}

/// Where the ssh module writes what it decides (`atomos-modules`), the whole
/// of `sshd`'s configuration, which a breaker sets aside.
const CONFIGURED: &str = "/etc/ssh/sshd_config";

/// Where a breaker says what sshd reads before anything else -- the
/// directory the configuration includes on its first line -- the first
/// value it reads of a setting being the one it keeps.
const FIRST: &str = "/etc/ssh/sshd_config.d/00-atomos-broken.conf";

/// A breaker that has sshd read `lines` before anything atomos wrote, and
/// takes them away (Q-230).
fn first_said(lines: &str) -> Breaker {
    Breaker::Commands {
        breaks: format!("printf %s {} > {FIRST}", super::quoted(lines)),
        mends: format!("rm {FIRST}"),
    }
}

/// How an audit of the SSH server is broken: a weak MAC offered first --
/// SHA-1's, which an auditor warns of -- and the running server told.
pub(super) fn audit_broken() -> Breaker {
    first_said_to_the_server("MACs hmac-sha2-256-etm@openssh.com,hmac-sha1\n")
}

/// [`first_said`], and the running server told, where what it offers a
/// client is asked: it offers what it read when it started.
fn first_said_to_the_server(lines: &str) -> Breaker {
    let reloaded = "systemctl reload ssh.service";
    Breaker::Commands {
        breaks: format!("printf %s {} > {FIRST} && {reloaded}", super::quoted(lines)),
        mends: format!("rm {FIRST} && {reloaded}"),
    }
}

/// The keywords of the lines a breaker that sets the configuration aside
/// leaves of it: where OpenSSH's own directory is read, and the host key,
/// without which `sshd -T` reads nothing at all -- so that a claim it breaks
/// fails for want of its own line, as sshd's reading of a configuration
/// without it, never for want of a configuration.
pub const SSH_KEPT_WHEN_SET_ASIDE: &[&str] = &["Include", "HostKey", "HostKeyAgent"];

/// Where a breaker keeps the configuration it set aside.
const ASIDE: &str = "/run/atomos-broken-sshd.conf";

/// A breaker that moves what the ssh module wrote aside, leaving
/// [`SSH_KEPT_WHEN_SET_ASIDE`]'s lines of it in its place, and puts it back.
fn set_aside() -> Breaker {
    let kept = SSH_KEPT_WHEN_SET_ASIDE.join("|");
    Breaker::Commands {
        breaks: format!("mv {CONFIGURED} {ASIDE} && grep -E '^({kept}) ' {ASIDE} > {CONFIGURED}"),
        mends: format!("mv {ASIDE} {CONFIGURED}"),
    }
}

/// Whether sshd, reading its configuration for a connection by this account,
/// has a line allowing exactly it -- or, with `allowed` false, has none. sshd
/// has to have read it: a configuration it refuses is not one that denies.
fn allows(name: &str, allowed: bool) -> Vec<String> {
    let not = if allowed { "" } else { "! " };
    vec![
        "sh".to_owned(),
        "-c".to_owned(),
        format!(
            "read=$(sshd -T -C user={name}) && {not}printf '%s\\n' \"$read\" | grep -qx 'allowusers {name}'"
        ),
    ]
}

/// The base64 body of a public key, which is the part that authenticates.
fn key_body(key: &str) -> String {
    key.split_whitespace().nth(1).unwrap_or(key).to_owned()
}

/// Each key the `ssh` block writes for an account, in its file of
/// [`SSH_AUTHORISED_KEYS`]: the body alone, as the comment at the end of a
/// key line is free text that no part of the system depends on.
fn declared_keys(granted: &crate::schema::SshUser) -> Vec<Expectation> {
    let name = &granted.user.value;
    granted
        .declared()
        .enumerate()
        .map(|(index, key)| Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("ssh:key/{name}/{index}"),
            level: Level::One,
            origin: Origin::declared("ssh.users.keys", key.defined.line()),
            check: Check::FileContains {
                path: authorised_keys(name),
                needle: key_body(&key.value),
            },
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::SshDirective;

    #[test]
    fn a_directive_is_reported_as_sshd_reads_it_back() {
        // Verifies: STD-SEC-57
        // Class: C.
        // Technique: one case for each way
        // sshd reads a directive back -- as written, its keyword in lower
        // case, or expanded (oracle: `sshd -T` of OpenSSH 10.0p2).
        assert_eq!(
            SshDirective::same("MaxAuthTries", "3").reported(),
            "maxauthtries 3"
        );
        assert_eq!(
            SshDirective::read_as("RekeyLimit", "1G 1h", "rekeylimit 1073741824 3600").reported(),
            "rekeylimit 1073741824 3600"
        );
    }
}
