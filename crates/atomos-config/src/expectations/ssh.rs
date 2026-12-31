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

// The SSH lists are the cryptography register's (its rows
// `SshKeyAgreement`, `SshCiphersAndMacs` and `SshSignatures`), each read
// from its profile as OpenSSH's configuration writes it: what the
// machine's `sshd` offers and accepts, what its client and the one `atomos
// ssh trust` writes take a project's machine by, never written again here.
use atomos_cryptography::policy::{
    Allowance, FOREIGN_SIGNATURES, Peer, SSH, SSH_FOREIGN_HOST_KEYS,
};
use atomos_program_manifest::OUT_OF_REACH;

use super::{
    Argv, Breaker, Check, Expectation, Level, Origin, Outcome, Scripted, Section, dropped_in,
    dropped_in_sections,
};
use crate::error::Location;
use crate::openings::SSH_PORT;
use crate::schema::firewall::Port;
use crate::schema::{Config, SECURITY_KEY, SSH_CONNECTION_WEIGHT, SSH_UNIT};

/// SFTP as every account is given it but those `ssh.users` names: `sshd`'s
/// own, refusing every request -- `-p` lists the requests it allows, and
/// `none` names none.
pub const SSH_SFTP_REFUSED: &str = "sftp internal-sftp -p none";

/// SFTP as the accounts `ssh.users` names are given it, in a `Match` block
/// of theirs: `sshd`'s own, whole.
pub const SSH_SFTP: &str = "sftp internal-sftp";

/// What a client of the project is told of the project's machines, each
/// setting as `ssh_config` says it, in a `Host` block of their names -- the
/// machine's own client's before any other: taken
/// by their certificates alone -- a key the authority did not certify is
/// refused, never offered to be trusted, as OpenSSH's default `ask` would --
/// and Ed25519 alone, for a host key, an authority and a person's own key.
/// One list for the machine's own client and the one `atomos ssh trust`
/// writes.
pub const SSH_CLIENT_POLICY: &[(&str, &str)] = &[
    ("StrictHostKeyChecking", "yes"),
    ("HostKeyAlgorithms", SSH.host_keys),
    ("CASignatureAlgorithms", SSH.authorities),
    ("PubkeyAcceptedAlgorithms", SSH.person_keys),
];

/// What the machine's own client asks a project's machine for beside
/// [`SSH_CLIENT_POLICY`], in the same `Host` block: the cryptography
/// register's key exchange, cipher and MAC, as its `sshd` offers them --
/// between atomos's machines the highest key exchange alone
/// (D-20261227-1555-8). Not in the file `atomos ssh trust` writes on an
/// administrator's computer: an OpenSSH there older than 9.9 refuses its
/// whole configuration over a name it does not know, every host's, where
/// the project's servers refuse it alone.
pub const SSH_CLIENT_TRANSPORT: &[(&str, &str)] = &[
    ("KexAlgorithms", SSH.key_exchange),
    ("Ciphers", SSH.ciphers),
    ("MACs", SSH.macs),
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
    // Each list of algorithms the cryptography register's (roadmap M4.24):
    // the key exchange the highest the image's OpenSSH offers, alone --
    // ML-KEM-768 in a hybrid with X25519, which a quantum computer cannot
    // read back later (D-20261227-1555-8, Q-411); no NTRU Prime, no
    // classical exchange.
    SshDirective::same("KexAlgorithms", SSH.key_exchange),
    // AES-256 in GCM, which carries its own MAC and which every processor
    // atomos runs on does in hardware: the BSI's, and not ChaCha20-Poly1305,
    // which CIS 5.1.6 takes away for a client too old to have the strict key
    // exchange that answers the Terrapin attack.
    SshDirective::same("Ciphers", SSH.ciphers),
    // Never used beside an AEAD cipher; the BSI's, encrypt-then-MAC, for a
    // client that would look for one.
    SshDirective::same("MACs", SSH.macs),
    // The one host key there is (Q-128), and its certificate.
    SshDirective::same("HostKeyAlgorithms", SSH.host_keys),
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
    SshDirective::same("PubkeyAcceptedAlgorithms", SSH.person_keys),
    // And a certificate's authority signs with Ed25519 alone.
    SshDirective::same("CASignatureAlgorithms", SSH.authorities),
    // A security key signs only when it is touched, whatever an
    // authorized_keys line could say: written out, because the guarantee is
    // the reason such a key is accepted (Q-087).
    SshDirective::same("PubkeyAuthOptions", "touch-required"),
    // SFTP, sshd's own (`internal-sftp`), which never starts a program
    // through the account's shell -- and by default answering every request
    // with a refusal (`-p none`: no request allowed): the accounts `ssh.users`
    // names are given the whole of it by a `Match` block of theirs, which
    // replaces this; every other account is not. Defined here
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
    // The identification every client is sent before anything is agreed
    // names the software alone, `SSH-2.0-OpenSSH_<version>`: not Debian's
    // name and package revision, which Debian's sshd adds after it by
    // default (roadmap M18.55, REQ-IMAGE-363). What remains is the
    // protocol's, which clients choose their workarounds by (RFC 4253,
    // section 4.2); OpenSSH has no setting for it.
    SshDirective::same("DebianBanner", "no"),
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

/// The directory under `/run` the host key is made or opened in at a
/// start, before the agent is given it: root's alone, made by systemd for
/// each unit that writes it (`RuntimeDirectory=`) and kept until the
/// machine stops -- a start writes nothing of the image's, `/etc/ssh` least
/// of all (STD-STRUCT-27, decision 0094).
pub const SSH_HOST_KEY_PLACE: &str = "/run/atomos-ssh-host-key";

/// The host key in [`SSH_HOST_KEY_PLACE`]: where `sshd-keygen.service`
/// makes it on a start that has none, and the key the TPM keeps is opened
/// to -- read from there by systemd into the agent's credential directory,
/// or handed to the vault and taken away where the vault keeps it.
pub const SSH_HOST_KEY_MADE: &str = "/run/atomos-ssh-host-key/ssh_host_ed25519_key";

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
/// the account -- a person's or root's. One name for the modules that
/// write it and the claims that ask it.
#[must_use]
pub fn authorised_keys(account: &str) -> String {
    SSH_AUTHORISED_KEYS.replace("%u", account)
}

/// The directory of the ESP a machine whose vault keeps no host key keeps it
/// in, beside its machine ID and below it: one of its own, the one place on
/// the ESP the unit that seals the key may write -- never the machine ID
/// beside it.
pub const SSH_HOST_KEY_DIRECTORY: &str = "/efi/EFI/ATOMOS/ssh";

/// Where a machine whose vault keeps no host key keeps it instead: in
/// [`SSH_HOST_KEY_DIRECTORY`], sealed to its TPM as a systemd credential
/// (decision 0065: the image's signed PCR policy for PCR 11, and PCR 7 and
/// PCR 12 by their values) -- an eight-and-three name, as the files beside
/// its directory have. One name for the module that seals and opens it and
/// the claim that asks for it.
pub const SSH_HOST_KEY_SEALED: &str = "/efi/EFI/ATOMOS/ssh/host.tpm";

/// Where PID 1 hands [`SSH_HOST_KEY_SEALED`] on to be opened: a copy of
/// what it read, there only where the key is sealed exactly as atomos seals
/// it -- the ESP is not signed, and `systemd-creds` opens a credential
/// however it says it is sealed (`atomos_init::sealed_key`). The one file
/// the unit that opens the key opens.
pub const SSH_HOST_KEY_HANDED: &str = "/run/atomos-init/ssh-host-key.tpm";

/// Where PID 1 leaves why it refused [`SSH_HOST_KEY_SEALED`], one line,
/// for the claim to say.
pub const SSH_HOST_KEY_REFUSED: &str = "/run/atomos-init/ssh-host-key-refused";

/// Where PID 1 leaves that the ESP kept no sealed host key and the
/// installation's mark that one is to be made as the machine booted: the
/// installation's first start, the one boot whose key made at this boot the
/// claim takes for the machine's, and the one the units that make and seal
/// a key run at (roadmap M4.276). The image check's marker of a key made at
/// a start: no other start makes one.
pub const SSH_HOST_KEY_TO_MAKE: &str = "/run/atomos-init/ssh-host-key-to-make";

/// The unit that opens the sealed host key before `sysinit.target`, where
/// the signed PCR policy still opens what is sealed to it.
pub const SSH_HOST_KEY_OPEN: &str = "atomos-ssh-host-key-open";

/// The unit that seals a host key made at this boot to the TPM.
pub const SSH_HOST_KEY_SEAL: &str = "atomos-ssh-host-key-seal";

/// Where `systemd-creds` writes the host key it sealed at this start: in
/// [`SSH_HOST_KEY_SEAL`]'s own runtime directory, which systemd makes empty
/// as the unit starts (`atomos_init::sealing::SEALED_NOW`).
pub const SSH_HOST_KEY_SEALED_NOW: &str = "/run/atomos-ssh-host-key-seal/host.tpm";

/// What `atomos-init` is asked before the host key is sealed: whether a key
/// may be sealed at this boot (`atomos_init::boot::SEALING_ALLOWED`).
pub const SSH_HOST_KEY_SEALING_ALLOWED: &str = "sealing-allowed";

/// What `atomos-init` is asked once the host key is sealed: the sealing
/// proven and the key put on the ESP, in one process
/// (`atomos_init::boot::KEEP_THE_SEALED_HOST_KEY`).
pub const SSH_HOST_KEY_KEEP: &str = "keep-the-sealed-host-key";

/// What `atomos-init` is asked once the unit that opens the sealed host key
/// stopped: whether the key is in place, and where it is not, said in the
/// journal with the next step (`atomos_init::boot::HOST_KEY_OPENED`).
pub const SSH_HOST_KEY_OPENED_SAID: &str = "host-key-opened";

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

/// The SSH client's configuration atomos writes whole, as it writes
/// `sshd`'s ([`SSH_SERVER_CONFIGURATION`]): the one file OpenSSH's client
/// reads for every account, including nothing -- not Debian's
/// `ssh_config.d`, whose `Include` line upstream's file has not, and which
/// a package's file in it would speak first in.
pub const SSH_CLIENT_CONFIGURATION: &str = "/etc/ssh/ssh_config";

/// What the machine's own SSH client is told of every server before any
/// `Host` block: that a person's `known_hosts` names a server by a hash of
/// its name and address alone, so that a home disclosed -- a disk read, a
/// backup let out -- lists no server its person reaches.
pub const SSH_CLIENT_HASHED: (&str, &str) = ("HashKnownHosts", "yes");

/// The peer a server a declared exception over SSH names is: one that
/// allows a classical key agreement, as SSH has no TLS 1.2.
const EXCEPTED_PEER: Peer = Peer::Foreign(Some(Allowance::ClassicalKeyAgreement));

/// What the machine's own SSH client is told of a server a declared
/// exception over SSH names (D-20261227-2253-12), in a `Host` block of its
/// name: the classical key exchanges after the profile's, and BSI
/// TR-02102-4's other ciphers and MACs after the profile's -- for that
/// server alone, never `Host *`.
pub const SSH_CLIENT_EXCEPTED: [(&str, &str); 3] = [
    ("KexAlgorithms", EXCEPTED_PEER.ssh_key_exchange()),
    ("Ciphers", EXCEPTED_PEER.ssh_ciphers()),
    ("MACs", EXCEPTED_PEER.ssh_macs()),
];

/// What the machine's own SSH client is told of every other server, in its
/// `Host *` part, each setting as `ssh_config` says it: the profile's key
/// exchange alone -- the highest the image's OpenSSH offers and the middle
/// level towards the outside (D-20261227-1555-8), no classical exchange but
/// by an exception (D-20261227-2253-12) -- its cipher and MAC; an RSA host
/// key of the foreign signatures' bits at the least, OpenSSH's own list of
/// host keys being the foreign signatures' ([`SSH_FOREIGN_HOST_KEYS`], left
/// to the client, which then prefers the kind it already knows); a
/// person's own key Ed25519 alone; and a server's first key asked about,
/// OpenSSH's own `ask`, said -- BSI TR-02102-4 section 3.6 asks that the key
/// be checked, not how a first contact is decided.
#[must_use]
pub fn ssh_client_outside() -> Vec<(&'static str, String)> {
    vec![
        (
            "KexAlgorithms",
            Peer::Foreign(None).ssh_key_exchange().to_owned(),
        ),
        ("Ciphers", SSH.ciphers.to_owned()),
        ("MACs", SSH.macs.to_owned()),
        ("RequiredRSASize", FOREIGN_SIGNATURES.rsa_floor.to_string()),
        ("PubkeyAcceptedAlgorithms", SSH.person_keys.to_owned()),
        ("StrictHostKeyChecking", "ask".to_owned()),
    ]
}

/// The patterns of the project's machines the machine's own SSH client
/// takes by their certificates alone, comma-separated, where it trusts the
/// project's authority -- the `ssh` block's machine -- and its project
/// names any; none where not.
#[must_use]
pub fn ssh_client_project(config: &Config) -> Option<String> {
    (config.ssh.is_some()
        && config.ssh_hosts.authority.is_some()
        && !config.ssh_hosts.patterns.is_empty())
    .then(|| config.ssh_hosts.patterns.join(","))
}

/// The servers a declared exception over SSH names for the machine's SSH
/// client, in the order the project declares them -- but those the project's
/// machines' patterns take ([`ssh_client_project`]), whose `Host` block
/// comes first and is the one OpenSSH reads for them: a machine of the
/// project is taken by its certificate and the register's lists, never by
/// an exception.
#[must_use]
pub fn ssh_client_excepted(config: &Config) -> Vec<String> {
    let project = ssh_client_project(config);
    crate::schema::cryptography::over_ssh(&config.cryptographic_exceptions)
        .into_iter()
        .filter(|host| {
            project.as_deref().is_none_or(|patterns| {
                atomos_vault::ssh::pattern::overlap(patterns, host).is_none()
            })
        })
        .map(str::to_owned)
        .collect()
}

/// Whether the image of `config` carries OpenSSH's client, which its
/// configuration is then claimed of: with the `ssh` block's server, which
/// depends on it, with the backup's, which reaches the endpoints by it, or
/// where `packages` names either package. The ssh module writes the file in
/// every image all the same, so that a client a package brings by its
/// dependencies alone, which is not seen here, reads it too.
#[must_use]
pub fn ssh_client_carried(config: &Config) -> bool {
    config.ssh.is_some()
        || config.backup_carried().is_some()
        || config
            .packages
            .iter()
            .any(|package| ["openssh-client", "openssh-server"].contains(&package.value.as_str()))
}

/// The SSH server's configuration atomos writes whole -- [`SSH_POLICY`],
/// who may log in, the host key: written by the ssh module, and set aside
/// by the breaker of the claims that sshd reads it.
pub const SSH_SERVER_CONFIGURATION: &str = "/etc/ssh/sshd_config";

/// Reachability, access, and the absence of both where they were not declared.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    // The machine's own client, wherever the image carries it: with the
    // server, the backup's or a package named.
    let client = if ssh_client_carried(config) {
        client(config)
    } else {
        Vec::new()
    };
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
            .chain(client)
            .collect();
    };

    let mut out = reachability(config, ssh);
    out.extend(access(config, ssh));
    out.push(root(ssh));
    out.extend(host_key(config));
    out.extend(certified(config));
    out.push(policy());
    out.extend(client);
    out.extend(weighed());
    out
}

/// Where a person's login is asked from, and as whom: the first network SSH
/// answers on and the first account that logs in with a key the build made
/// it (Q-159), whose private half the test is handed -- the login
/// `ssh:logs_in` asks first. None where SSH is off or no account has such a
/// key.
pub(super) fn first_login(config: &Config) -> Option<(String, String)> {
    let ssh = config.ssh.as_ref()?;
    let network = ssh.reachable_from.value.first()?;
    let granted = ssh.users.value.iter().find(|granted| granted.generates())?;
    Some((network.value.clone(), granted.user.value.clone()))
}

/// A name no `Host` block of the machine's client configuration names --
/// in the domain RFC 2606 reserves as invalid, which no project's machine
/// and no server a declared exception names is in -- so that `ssh -G` reads
/// its `Host *` part for it.
const OUTSIDE: &str = "atomos-claim.invalid";

/// The line `ssh -G` prints of the client's setting `keyword` given
/// `value`: the keyword in lower case and the value as written, but a
/// `yes` of `StrictHostKeyChecking`, which it prints as `true`.
fn read_by_the_client(keyword: &str, value: &str) -> String {
    let value = match (keyword, value) {
        ("StrictHostKeyChecking", "yes") => "true",
        _ => value,
    };
    format!("{} {value}", keyword.to_ascii_lowercase())
}

/// The claims that the machine's own SSH client, asked how it reads its
/// configuration for `name` (`ssh -G`, as any account's client reads it,
/// none of which has a file of its own there), prints each of `lines`
/// whole: one claim a line, `family` and the line's keyword its id, each
/// asking `ssh -G` itself -- no shell -- whether its output holds the line
/// as a line of its own, and each broken by `breaker`. `ssh -G` prints its
/// configuration and ends: it connects to nobody.
fn the_client_reads(
    family: &str,
    name: &str,
    lines: &[String],
    (breaker, origin): (&Breaker, &Origin),
) -> Vec<Expectation> {
    lines
        .iter()
        .map(|line| Expectation {
            breaker: breaker.clone(),
            id: format!(
                "{family}/{}",
                line.split_once(' ')
                    .map_or(line.as_str(), |(keyword, _)| keyword)
            ),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: Argv::new(["ssh", "-G", name]),
                needle: format!("\n{line}\n"),
            },
        })
        .collect()
}

/// The `sed` script that renames the first `Host` line matching `pattern`
/// -- a `sed` address -- to a name no server has, so that the block below
/// it is read for no server.
fn host_unread(pattern: &str) -> String {
    format!("0,/^Host {pattern}$/s/^Host {pattern}$/Host atomos-broken.invalid/")
}

/// `name` as a `sed` address matches it: its dots and stars escaped.
fn matched(name: &str) -> String {
    name.replace('.', "\\.").replace('*', "\\*")
}

/// Where a breaker keeps the client's configuration it took a part of.
const CLIENT_ASIDE: &str = "/run/atomos-broken-ssh_config";

/// A breaker that leaves the client's configuration without what `sed`'s
/// `script` deletes of it, and puts it back.
fn client_without(script: &str) -> Breaker {
    Breaker::Commands {
        breaks: format!(
            "cp {SSH_CLIENT_CONFIGURATION} {CLIENT_ASIDE} && sed '{script}' {CLIENT_ASIDE} > \
             {SSH_CLIENT_CONFIGURATION}"
        ),
        mends: format!("mv {CLIENT_ASIDE} {SSH_CLIENT_CONFIGURATION}"),
        outcome: Outcome::Otherwise,
    }
}

/// The machine's own SSH client as OpenSSH reads its configuration
/// (`ssh -G`): towards a server outside the project, the profile's key
/// exchange alone, its cipher and MAC, the foreign signatures' host keys
/// and RSA floor, a person's key Ed25519 alone, a first key asked about,
/// and the names it learns hashed; and towards each server a declared
/// exception over SSH names, the classical exchanges, ciphers and MACs
/// after the profile's ([`SSH_CLIENT_EXCEPTED`]). One claim a line:
/// `ssh:client/<keyword>` for the server outside, and
/// `ssh:client/<server>/<keyword>` for each server excepted. Its oracle is
/// the cryptography register, whose lists the module writes. The outside's
/// are broken by the file's `Host *` part left out, which leaves the
/// client OpenSSH's own defaults -- twelve key exchanges, the classical
/// among them, and `hmac-sha1`; an excepted server's by its `Host` line
/// renamed, which leaves it the `Host *` part's lists.
///
/// Verifies: REQ-CRYPTO-157
/// Class: P.
fn client(config: &Config) -> Vec<Expectation> {
    let origin = Origin::defaulted("ssh");
    let outside: Vec<String> = ssh_client_outside()
        .iter()
        .map(|(keyword, value)| read_by_the_client(keyword, value))
        .chain([
            read_by_the_client(SSH_CLIENT_HASHED.0, SSH_CLIENT_HASHED.1),
            read_by_the_client("HostKeyAlgorithms", SSH_FOREIGN_HOST_KEYS),
        ])
        .collect();
    let excepted: Vec<String> = SSH_CLIENT_EXCEPTED
        .iter()
        .map(|(keyword, value)| read_by_the_client(keyword, value))
        .collect();
    let mut out = the_client_reads(
        "ssh:client",
        OUTSIDE,
        &outside,
        (&client_without("/^Host \\*$/,$d"), &origin),
    );
    for host in ssh_client_excepted(config) {
        out.extend(the_client_reads(
            &format!("ssh:client/{host}"),
            &host,
            &excepted,
            (&client_without(&host_unread(&matched(&host))), &origin),
        ));
    }
    out
}

/// What the image claims of how the kernel's out-of-memory killer weighs
/// the SSH server (decision 0354; speed-r8): a connection's process at any
/// process's weight ([`SSH_CONNECTION_WEIGHT`]) beside the listener out of
/// the killer's reach, as sshd sets it -- the weight a person's shell
/// starts at -- and the server running on where the killer ended one
/// connection's process (`OOMPolicy=continue`).
///
/// The connection is one the claim opens to the server on the loopback,
/// read until sshd's process for it has said its version: that process,
/// sshd's own and no person's, is the one a person's shell inherits its
/// weight from. Broken by the server's unit weighed out of reach -- sshd
/// then hands its connections the -1000 it started with, which a shell
/// would inherit -- and by systemd's own policy, `stop`, said again.
fn weighed() -> [Expectation; 2] {
    let restarted = format!("systemctl restart {SSH_UNIT}");
    [
        Expectation {
            breaker: dropped_in_sections(
                SSH_UNIT,
                &[(Section::Service, "OOMScoreAdjust=-1000\n")],
                Some((&restarted, &restarted)),
            ),
            id: "ssh:connection_weighed".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("ssh"),
            check: Check::CommandSucceeds {
                argv: vec![
                    "bash".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "set -u; main=$(systemctl show -P MainPID {SSH_UNIT}); group=$(systemctl \
                         show -P ControlGroup {SSH_UNIT}); [ \"$main\" -gt 0 ] || {{ echo \"sshd \
                         is not running\"; exit 1; }}; listener=$(cat \"/proc/$main/oom_score_adj\"); \
                         [ \"$listener\" = {OUT_OF_REACH} ] || {{ echo \"sshd's listener weighs \
                         $listener, not {OUT_OF_REACH}\"; exit 1; }}; exec 3<>/dev/tcp/127.0.0.1/{SSH_PORT} \
                         || {{ echo \"sshd took no connection on the loopback\"; exit 1; }}; read -r \
                         -t 10 -u 3 version || {{ echo \"sshd said no version within 10 s\"; exit 1; \
                         }}; n=0; for pid in $(cat \"/sys/fs/cgroup$group/cgroup.procs\"); do [ \
                         \"$pid\" != \"$main\" ] || continue; weighs=$(cat \"/proc/$pid/oom_score_adj\" \
                         2>/dev/null) || continue; [ \"$weighs\" = {SSH_CONNECTION_WEIGHT} ] || {{ echo \
                         \"the connection's process $pid ($(cat /proc/$pid/comm 2>/dev/null)) \
                         weighs $weighs, not {SSH_CONNECTION_WEIGHT}: a person's shell would \
                         inherit it\"; exit 1; }}; n=$((n + 1)); done; exec 3<&-; [ \"$n\" -gt 0 ] \
                         || {{ echo \"sshd started no process for the connection it took\"; \
                         exit 1; }}; echo \"sshd's listener weighs \
                         {OUT_OF_REACH}, the connection's $n processes {SSH_CONNECTION_WEIGHT}\""
                    ),
                ],
            },
        },
        Expectation {
            breaker: dropped_in(SSH_UNIT, Section::Service, "OOMPolicy=stop\n"),
            id: "ssh:outlives_a_killed_connection".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("ssh"),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "policy=$(systemctl show -P OOMPolicy {SSH_UNIT}) && [ \"$policy\" = \
                         continue ] || {{ echo \"{SSH_UNIT} says OOMPolicy=$policy, not \
                         continue\"; exit 1; }}; weight=$(systemctl show -P OOMScoreAdjust \
                         {SSH_UNIT}) && [ \"$weight\" = {SSH_CONNECTION_WEIGHT} ] || {{ echo \
                         \"{SSH_UNIT} says OOMScoreAdjust=$weight, not \
                         {SSH_CONNECTION_WEIGHT}\"; exit 1; }}"
                    ),
                ],
            },
        },
    ]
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
    out.extend(client_revoking(config));
    out
}

/// The machine's own SSH client holding every host key to the project's
/// revocation list, as OpenSSH reads its configuration (`ssh -G`) -- and,
/// for the machine's own last name where it has one, taking a machine of
/// the project by [`SSH_CLIENT_POLICY`] and [`SSH_CLIENT_TRANSPORT`]: by its
/// certificate alone, never asked about, and the register's lists. One
/// claim a line, `ssh:client_revoking/<keyword>`: the list's broken by the
/// file without its `RevokedHostKeys` line, which leaves a revoked key
/// unrefused; the project's lists by its `Host` block, the file's first,
/// renamed, which leaves a machine of the project the outside's.
fn client_revoking(config: &Config) -> Vec<Expectation> {
    let hosts = &config.ssh_hosts;
    let origin = Origin::in_the_project("revoked_host_keys", hosts.revoked_at);
    let listed = vec![read_by_the_client("RevokedHostKeys", SSH_REVOKED_HOSTS)];
    let unlisted = client_without("/^RevokedHostKeys /d");
    match hosts.principals.last() {
        Some(name) => {
            let project: Vec<String> = SSH_CLIENT_POLICY
                .iter()
                .chain(SSH_CLIENT_TRANSPORT)
                .map(|(keyword, value)| read_by_the_client(keyword, value))
                .collect();
            let mut out =
                the_client_reads("ssh:client_revoking", name, &listed, (&unlisted, &origin));
            // The project's `Host` block, the file's first, read for no
            // server.
            out.extend(the_client_reads(
                "ssh:client_revoking",
                name,
                &project,
                (&client_without(&host_unread(".*")), &origin),
            ));
            out
        }
        None => the_client_reads(
            "ssh:client_revoking",
            OUTSIDE,
            &listed,
            (&unlisted, &origin),
        ),
    }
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
fn taken(name: &str, recorded_at: Option<Location>) -> Expectation {
    let (id, argv) = Scripted::SshHostCertified.claim(
        "",
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "{}; case $said in *'{TAKEN}'*) exit 0 ;; esac; \
                 echo \"the machine's own client did not take it by its certificate \
                 for {name}: $said\" >&2; exit 1",
                asked_as(name)
            ),
        ],
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mv {SSH_HOST_CERTIFICATE} {SSH_HOST_CERTIFICATE}.aside && systemctl restart \
                 {SSH_UNIT}"
            ),
            mends: format!(
                "mv {SSH_HOST_CERTIFICATE}.aside {SSH_HOST_CERTIFICATE} && systemctl restart \
                 {SSH_UNIT}"
            ),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin: Origin::in_the_project("host_keys.key", recorded_at),
        check: Check::CommandSucceeds { argv },
    }
}

/// Where the project recorded no key of the machine's, so that its image
/// carries no certificate: the machine's own client, trusting the
/// authority alone, refuses it -- as every client of the project's does,
/// never asking whether to trust the key. Broken by trusting the machine's
/// bare key by its name, as a client asked would, and mended by taking the
/// line out again.
fn refused_uncertified(name: &str) -> Expectation {
    let (id, argv) = Scripted::SshHostUncertifiedRefused.claim(
        "",
        vec![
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
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "ssh-keyscan -t ed25519 127.0.0.1 2>/dev/null | sed 's/^127.0.0.1 /{name} /' \
                 >> {SSH_KNOWN_HOSTS}"
            ),
            mends: format!("sed -i '/^{name} ssh-ed25519 /d' {SSH_KNOWN_HOSTS}"),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin: Origin::in_the_project("host_keys.machine", None),
        check: Check::CommandSucceeds { argv },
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
    let (id, argv) = Scripted::SshHostsRevoked.claim(
        "",
        vec![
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
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mv {SSH_REVOKED_HOSTS} {SSH_REVOKED_HOSTS}.aside"),
            mends: format!("mv {SSH_REVOKED_HOSTS}.aside {SSH_REVOKED_HOSTS}"),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Two,
        origin: Origin::in_the_project("revoked_host_keys", config.ssh_hosts.revoked_at),
        check: Check::CommandSucceeds { argv },
    }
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
    let (family, read, origin) = match granted {
        Some(root) => (
            Scripted::SshRootByKeyOnly,
            "without-password",
            Origin::placed("ssh.users.user", &root.user),
        ),
        None => (Scripted::SshRootRefused, "no", Origin::defaulted("ssh")),
    };
    let (id, argv) = family.claim(
        "",
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!("sshd -T -C user=root | grep -qx 'permitrootlogin {read}'"),
        ],
    );
    Expectation {
        breaker: first_said("PermitRootLogin yes\n"),
        id,
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// The server reads its policy as it was written: every line of
/// [`SSH_POLICY`] in its own reading, `sshd -T` -- the key exchanges,
/// ciphers and MACs it offers and nothing else among them, keys alone, no
/// forwarding, the limits on connections that have not logged in -- and the
/// port the ssh module tells it, [`SSH_PORT`], the one the firewall opens.
/// That port is sshd's own default too: the line proves the port the server
/// answers on, not that the module wrote it, which the module's golden file
/// shows. Its oracle for the algorithms is the cryptography register, whose
/// lists the policy reads; broken by the register's lists and one more each,
/// read first: NTRU Prime's hybrid beside the key exchange, AES-128 beside
/// the cipher, SHA-256's MAC beside the MAC -- what the server offered before
/// the register's lists were built.
///
/// Verifies: STD-SEC-57, REQ-SEC-253
/// Class: P.
fn policy() -> Expectation {
    let lines: Vec<String> = SSH_POLICY
        .iter()
        .map(SshDirective::reported)
        .chain(std::iter::once(format!("port {SSH_PORT}")))
        .map(|line| super::quoted(&line))
        .collect();
    let (id, argv) = Scripted::SshPolicy.claim(
        "",
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "read=$(sshd -T) && for line in {}; do printf '%s\\n' \"$read\" | \
                 grep -qxF -- \"$line\" || {{ echo \"sshd -T does not say: $line\"; exit 1; }}; \
                 done",
                lines.join(" ")
            ),
        ],
    );
    Expectation {
        breaker: first_said(&format!(
            "KexAlgorithms {},sntrup761x25519-sha512\nCiphers {},aes128-gcm@openssh.com\n\
             MACs {},hmac-sha2-256-etm@openssh.com\n",
            SSH.key_exchange, SSH.ciphers, SSH.macs
        )),
        id,
        level: Level::Three,
        origin: Origin::defaulted("ssh"),
        check: Check::CommandSucceeds { argv },
    }
}

/// The host key agent's unit.
fn agent_unit() -> String {
    format!("{SSH_HOST_KEY_AGENT}.service")
}

/// The host key `sshd` answers with: Ed25519 alone, as whatever a machine
/// makes is as strong as it can be (Q-128) -- held by the host key agent,
/// which `sshd` asks to sign and never holds it itself; given to the agent by
/// the keyring from the device vault where the machine keeps one,
/// with no host key left where a start made it, under `/run`, and sealed
/// to the TPM, on the ESP,
/// where no vault keeps it.
fn host_key(config: &Config) -> Vec<Expectation> {
    let agent = agent_unit();
    let restarted = format!("systemctl restart {SSH_UNIT}");
    let (ed25519_id, ed25519_argv) = Scripted::SshHostKeyEd25519.claim(
        "",
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "sshd -T | awk '$1 == \"hostkey\" {{ n++; k = $2 }} \
                 $1 == \"hostkeyagent\" {{ a = $2 }} \
                 END {{ exit !(n == 1 && k == \"{SSH_HOST_KEY}\" && \
                 a == \"{SSH_HOST_KEY_AGENT_SOCKET}\") }}'"
            ),
        ],
    );
    let (agent_id, agent_argv) = Scripted::SshHostKeyAgent.claim(
        "",
        vec!["sh".to_owned(), "-c".to_owned(), signed_by_the_agent()],
    );
    let (withheld_id, withheld_argv) = Scripted::SshHostKeyWithheld.claim(
        "",
        vec!["sh".to_owned(), "-c".to_owned(), withheld_from_sshd()],
    );
    let mut out = vec![
        Expectation {
            // A second host key, which sshd answers with as well.
            breaker: first_said("HostKey /etc/ssh/ssh_host_rsa_key\n"),
            id: ed25519_id,
            level: Level::Three,
            origin: Origin::defaulted("ssh"),
            check: Check::CommandSucceeds { argv: ed25519_argv },
        },
        Expectation {
            // The agent stopped alone, sshd left running: it has nothing to
            // sign with, and a client is shown no key. A stop of the jobs of
            // its own takes no unit along that requires it; a start of sshd
            // while the agent is held would start sshd without it.
            breaker: Breaker::Stopped(
                super::Stopped::units([agent.clone()], Outcome::Otherwise).alone(),
            ),
            id: agent_id,
            level: Level::Three,
            origin: Origin::defaulted("ssh"),
            check: Check::CommandSucceeds { argv: agent_argv },
        },
        Expectation {
            // sshd given a credential after all, by a drop-in that lasts
            // until the machine starts again, and started on it.
            breaker: dropped_in_sections(
                SSH_UNIT,
                &[(Section::Service, "SetCredential=withheld:x\n")],
                Some((&restarted, &restarted)),
            ),
            id: withheld_id,
            level: Level::Three,
            origin: Origin::defaulted("ssh"),
            check: Check::CommandSucceeds {
                argv: withheld_argv,
            },
        },
    ];
    if let (true, Some(vault)) = (
        config.device_vault_pool().is_some(),
        config.vault_opened_at_boot(),
    ) {
        let (id, argv) = Scripted::SshHostKeyKept.claim(
            "",
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                // The agent took it from the keyring itself and keeps it in
                // its memory and its unit's store: its public half written,
                // no copy in a credential directory of systemd's (the
                // coordinator's ruling on speed-r15 D-1 (a), 2026-12-31), and
                // none in /etc/ssh.
                format!(
                    "test -s {SSH_HOST_KEY}.pub && \
                     test ! -e /run/credentials/{agent}/ssh_host_ed25519_key && \
                     set -- {SSH_HOST_KEY_PLACE}/ssh_host_*_key && test ! -e \"$1\""
                ),
            ],
        );
        out.push(Expectation {
            // A host key left where a start makes it after all -- its
            // directory made as systemd makes it, where no unit made it at
            // this start: a start that found the key kept makes none.
            breaker: Breaker::Commands {
                breaks: format!(
                    "install -d -m 0700 {SSH_HOST_KEY_PLACE} && touch \
                     {SSH_HOST_KEY_PLACE}/ssh_host_rsa_key"
                ),
                mends: format!("rm -f {SSH_HOST_KEY_PLACE}/ssh_host_rsa_key"),
                outcome: Outcome::Otherwise,
            },
            id,
            level: Level::Three,
            origin: Origin::placed("vault.unlock", &vault.value.unlock),
            check: Check::CommandSucceeds { argv },
        });
    } else {
        out.extend(sealed_to_its_tpm());
    }
    out
}

/// What a machine whose vault keeps no host key claims of the key its TPM
/// keeps (decision 0065): that this boot's key is the sealed one, that what
/// puts a sealed key on the ESP puts none whose sealing it has not seen
/// (roadmap M4.279) and none over a sealed key PID 1 handed on (M4.278),
/// and that the moment the image's signed PCR policy opens it in is over.
fn sealed_to_its_tpm() -> [Expectation; 4] {
    let (id, argv) = Scripted::SshHostKeySealed.claim(
        "",
        vec!["sh".to_owned(), "-c".to_owned(), sealed_to_the_tpm()],
    );
    [
        Expectation {
            // The sealed key set aside: the ESP no longer keeps it.
            breaker: Breaker::Commands {
                breaks: format!("mv {SSH_HOST_KEY_SEALED} {SSH_HOST_KEY_SEALED}.aside"),
                mends: format!("mv {SSH_HOST_KEY_SEALED}.aside {SSH_HOST_KEY_SEALED}"),
                outcome: Outcome::Otherwise,
            },
            id,
            level: Level::Three,
            origin: Origin::defaulted("ssh"),
            check: Check::CommandSucceeds { argv },
        },
        Expectation {
            // A program in atomos-init's place that refuses nothing: the
            // claim's command succeeds, and says nothing.
            breaker: Breaker::Commands {
                breaks: format!("mount --bind /usr/bin/true {}", atomos_programs::INIT.path),
                mends: format!("umount {}", atomos_programs::INIT.path),
                outcome: Outcome::Otherwise,
            },
            id: "ssh:host_key_sealing_proven".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("ssh"),
            check: Check::CommandRefused {
                argv: kept_as_asked(SSH_HOST_KEY_SEALING_PROVEN_UNIT, &[]),
                needle: format!("the sealing left no credential at {SSH_HOST_KEY_SEALED_NOW}"),
            },
        },
        Expectation {
            // The same: a program that refuses nothing.
            breaker: Breaker::Commands {
                breaks: format!("mount --bind /usr/bin/true {}", atomos_programs::INIT.path),
                mends: format!("umount {}", atomos_programs::INIT.path),
                outcome: Outcome::Otherwise,
            },
            id: "ssh:host_key_handed_kept".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("ssh"),
            check: Check::CommandRefused {
                argv: kept_as_asked(
                    SSH_HOST_KEY_HANDED_KEPT_UNIT,
                    &[&format!(
                        "--property=BindReadOnlyPaths=/dev/null:{SSH_HOST_KEY_HANDED}"
                    )],
                ),
                needle: format!(
                    "PID 1 handed the sealed key on at this start ({SSH_HOST_KEY_HANDED})"
                ),
            },
        },
        moment_closed_claim(Scripted::SshSealedMomentClosed, Origin::defaulted("ssh")),
    ]
}

/// The transient unit the claim `ssh:host_key_sealing_proven` asks
/// `atomos-init` in, by `systemd-run --unit=`.
const SSH_HOST_KEY_SEALING_PROVEN_UNIT: &str = "atomos-ssh-host-key-sealing-proven.service";

/// The transient unit the claim `ssh:host_key_handed_kept` asks
/// `atomos-init` in, by `systemd-run --unit=`.
const SSH_HOST_KEY_HANDED_KEPT_UNIT: &str = "atomos-ssh-host-key-handed-kept.service";

/// What puts the host key a start sealed on the ESP asked as a start
/// leaves it where the result it needs did not come (systemd 257 may count
/// a command of a unit with `PrivatePIDs=yes` done while it still runs,
/// roadmap M24.79 as amended 2026-12-28): `atomos-init` in a transient unit
/// of its own, whose `/run` is empty -- no credential sealed at this start,
/// no sealed key PID 1 handed on, no host key in its place -- but for what
/// `more` lays there, and to which the ESP is read-only, so that the claim
/// changes nothing even where the program would act. Asked without a shell:
/// `systemd-run` passes on what the program says. The unit is `unit`, the
/// claim's own name: its refusal fails it, and systemd says so at
/// `warning` under that name, which a start's list names alone (roadmap
/// M22.420) -- never under a name systemd makes up for any transient unit.
fn kept_as_asked(unit: &str, more: &[&str]) -> Argv {
    let mut argv: Vec<String> = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    argv.push(format!("--unit={unit}"));
    argv.extend(
        [
            "--property=TemporaryFileSystem=/run",
            "--property=ReadOnlyPaths=-/efi",
        ]
        .map(str::to_owned),
    );
    argv.extend(more.iter().map(|property| (*property).to_owned()));
    argv.extend([
        atomos_programs::INIT.path.to_owned(),
        SSH_HOST_KEY_KEEP.to_owned(),
    ]);
    Argv::new(argv)
}

/// The claim of `family`, whose id has no variable part, that the moment
/// the image's signed PCR policy opens what is sealed to it is over by the
/// time the claims are asked ([`moment_closed`], decision 0065): one for
/// every machine whose units open a sealed secret -- the SSH host key's,
/// the vault's -- asked once.
pub(super) fn moment_closed_claim(family: Scripted, origin: Origin) -> Expectation {
    barrier_held(
        family,
        origin,
        &Barrier {
            unit: PCR_BARRIER,
            word: SYSINIT,
            before: vec![NETWORK_PRE.to_owned()],
            after: Vec::new(),
        },
    )
}

/// The claim of `family`, whose id has no variable part, that `barrier`
/// held: it measured its word, stops the machine where it fails, and is
/// ordered as it says ([`moment_closed`]).
pub(super) fn barrier_held(family: Scripted, origin: Origin, barrier: &Barrier<'_>) -> Expectation {
    let (id, argv) = family.sh("", moment_closed(barrier));
    Expectation {
        // The barrier's halt taken back by a drop-in under `/run`, which
        // systemd reads after the image's: the machine would run on where
        // the moment stayed open.
        breaker: dropped_in(barrier.unit, Section::Unit, "FailureAction=none\n"),
        id,
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// A unit that ends a moment the image's signed PCR policy opens what is
/// sealed to it in, by measuring a phase word into PCR 11 (decision 0065):
/// systemd's own at `sysinit`, and atomos's before the pools are read
/// (roadmap M4.60).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Barrier<'a> {
    /// Its unit.
    pub(super) unit: &'a str,
    /// The word it measures, as systemd's record of its measurements says
    /// it.
    pub(super) word: &'a str,
    /// The units it is ordered before, and that need it: what the moment
    /// must be over for.
    pub(super) before: Vec<String>,
    /// The units it is ordered after: what opens a secret in the moment.
    pub(super) after: Vec<String>,
}

/// What systemd records of every measurement it makes into a PCR, one JSON
/// record each: among them the phase `sysinit`, by
/// `systemd-pcrphase-sysinit.service`, into PCR 11.
const MEASURED: &str = "/run/log/systemd/tpm2-measure.log";

/// The unit that ends the moment the image's signed PCR policy opens what
/// is sealed to it, by measuring `sysinit` into PCR 11 (decision 0065).
pub const PCR_BARRIER: &str = "systemd-pcrphase-sysinit.service";

/// The phase systemd's barrier measures.
const SYSINIT: &str = "sysinit";

/// What nothing of the network's starts before.
const NETWORK_PRE: &str = "network-pre.target";

/// Whether the moment that opens what is sealed to the image's signed PCR
/// policy has ended by the time the claims are asked, and is held to
/// (decision 0065): systemd's manager took `barrier` -- `FailureAction`
/// `halt`, or `reboot` on a boot `atomos-trial-generator` laid the trial's
/// drop-in over it for, as a version on trial starts again rather than stop
/// (decision 0067), and each unit it is to be before after it, as it says of
/// the unit, drop-ins and all, and each it is to be after before it -- PCR
/// 11 measured on past the value the policy signed -- its word among
/// systemd's measurements -- and PCR 12 noughts, as an atomos boot leaves it
/// and as what is sealed was sealed to it. Each reason said where it has
/// not.
fn moment_closed(barrier: &Barrier<'_>) -> String {
    use std::fmt::Write as _;

    use crate::schema::update::ON_TRIAL_NAMED;
    let Barrier {
        unit,
        word,
        before,
        after,
    } = barrier;
    let ordered = |property: &str, units: &[String], said: &str| {
        units.iter().fold(String::new(), |mut script, other| {
            let _ = write!(
                script,
                "case \" $(systemctl show -P {property} {unit}) \" in *' {other} '*) ;; \
                 *) said=\"$said {unit} is not ordered {said} {other};\";; esac; "
            );
            script
        })
    };
    let before = ordered("Before", before, "before");
    let after = ordered("After", after, "after");
    format!(
        "said=; action=$(systemctl show -P FailureAction {unit}); \
         case \"$action\" in halt) ;; \
         reboot) [ -e /run/systemd/generator/{unit}.d/{ON_TRIAL_NAMED} ] || \
         said=\" {unit} starts the machine again where it fails, and the version is not \
         on trial;\";; \
         *) said=\" {unit} does not stop the machine where it fails \
         (FailureAction=$action);\";; esac; \
         {before}{after}\
         grep -qs '\"string\":\"{word}\"' {MEASURED} || said=\"$said PCR 11 was not \
         measured on past the signed policy ({unit}: $(systemctl show -P Result \
         {unit})), so what is sealed to it still opens;\"; \
         pcr=$(cat /sys/class/tpm/tpm0/pcr-sha256/12 2>/dev/null); \
         case \"$pcr\" in ''|*[!0]*) said=\"$said PCR 12 holds ${{pcr:-nothing readable}}, \
         not noughts;\";; esac; \
         test -z \"$said\" || {{ echo \"the moment that opens sealed secrets is not over:$said\"; \
         exit 1; }}"
    )
}

/// Whether the host key this boot answers with is the one the TPM keeps: its
/// sealed copy on the ESP, and this boot's key opened from it before
/// `sysinit.target` -- or, on the installation's first start, where PID 1
/// found nothing sealed on the ESP and the installation's mark, and said
/// so, made and sealed at this boot, and served only once sealed. A boot
/// PID 1 said neither of -- none handed on, none refused, none to make: a
/// key gone from the ESP, which no start makes anew -- makes none and
/// offers no SSH.
/// A sealed key that did not open, or that PID 1 refused as not sealed as
/// atomos seals it, is kept, and the start offers no SSH rather than
/// another identity (roadmap M4.276): said, with how the opening unit ended
/// or why the key was refused -- the whole finding, its cause and its next
/// step, is in the journal -- until a boot opens it again. Each reason said.
fn sealed_to_the_tpm() -> String {
    let open = format!("{SSH_HOST_KEY_OPEN}.service");
    let seal = format!("{SSH_HOST_KEY_SEAL}.service");
    format!(
        "said=; mountpoint -q /efi || said=\" no ESP is mounted at /efi;\"; \
         test -s {SSH_HOST_KEY_SEALED} || said=\"$said no host key is sealed at \
         {SSH_HOST_KEY_SEALED};\"; \
         if test -e {SSH_HOST_KEY_REFUSED}; then \
         said=\"$said the key sealed before was refused before it was opened, as $(cat \
         {SSH_HOST_KEY_REFUSED}), and is kept: no key is made in its place, and this start \
         offers no SSH;\"; \
         elif systemctl is-active -q {open}; then :; \
         elif test \"$(systemctl show -P ConditionResult {open})\" = yes; then \
         said=\"$said the key sealed before did not open ($(systemctl show -P Result \
         {open})), and is kept: no key is made in its place, and this start offers no SSH;\"; \
         elif test ! -e {SSH_HOST_KEY_TO_MAKE}; then \
         said=\"$said atomos-init neither handed the sealed key on, nor refused it, nor found \
         the installation's mark that one is to be made (its console line says why), so no key \
         is made, and this start offers no SSH;\"; \
         elif ! systemctl is-active -q {seal}; then \
         said=\"$said the first key this machine made was not sealed ($(systemctl show -P \
         Result {seal})), and is not served;\"; fi; \
         test -z \"$said\" || {{ echo \"the host key is not the one the TPM keeps:$said\"; \
         exit 1; }}"
    )
}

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
         test \"$n\" = 0 || said=\"$said {SSH_UNIT} is given credentials by $p;\"; done; \
         held=$(echo $(ls -A /run/credentials/{SSH_UNIT} 2>/dev/null)); \
         test -z \"$held\" || said=\"$said {SSH_UNIT}'s credential directory holds $held;\"; \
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
            origin: Origin::placed("ssh.reachable_from", wanted),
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
            origin: Origin::placed("ssh.reachable_from", wanted),
            check: Check::SshAudited {
                network: wanted.value.clone(),
                on: wanted.value.clone(),
            },
        });
        // And what it says of itself before anything is agreed names the
        // software alone: not Debian, nor the package's revision
        // (`DebianBanner no`, roadmap M18.55).
        out.push(Expectation {
            // Debian's default, the name and revision said again.
            breaker: identification_broken(),
            id: format!("ssh:identified/{}", wanted.value),
            level: Level::Four,
            origin: Origin::placed("ssh.reachable_from", wanted),
            check: Check::SshIdentified {
                network: wanted.value.clone(),
                on: wanted.value.clone(),
            },
        });
    }

    // Every declared network that was *not* named. This is the half that turns
    // "reachable from private" into a statement with content.
    let unnamed = Origin::written(
        "ssh.reachable_from",
        ssh.reachable_from.value.first().map(crate::schema::at),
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
        let (id, argv) = allows(name, true);
        out.push(Expectation {
            breaker: set_aside(),
            id,
            level: Level::Two,
            origin: Origin::placed("ssh.users.user", &granted.user),
            check: Check::CommandSucceeds { argv },
        });

        out.extend(declared_keys(granted));

        // A security key is accepted, and only touched: sshd's own reading of
        // both, for an account that has one.
        if let Some(key) = granted
            .declared()
            .find(|key| key.value.trim_start().starts_with(SECURITY_KEY))
        {
            let (id, argv) = Scripted::SshSecurityKey.claim(
                name,
                vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "read=$(sshd -T -C user={name}) && printf '%s\\n' \"$read\" | \
                         grep -qx 'pubkeyacceptedalgorithms .*{SECURITY_KEY}.*' && printf \
                         '%s\\n' \"$read\" | grep -qx 'pubkeyauthoptions touch-required'"
                    ),
                ],
            );
            out.push(Expectation {
                breaker: set_aside(),
                id,
                level: Level::Two,
                origin: Origin::placed("ssh.users.keys", key),
                check: Check::CommandSucceeds { argv },
            });
        }

        if granted.generates() {
            let authorised = authorised_keys(name);
            out.push(Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("ssh:generated_key/{name}"),
                level: Level::One,
                origin: Origin::placed("ssh.users.keys", &granted.keys),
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
                    // No key of the account's: the server refuses the login.
                    breaker: Breaker::Commands {
                        breaks: format!("mv {authorised} {authorised}.broken"),
                        mends: format!("mv {authorised}.broken {authorised}"),
                        outcome: Outcome::Refused,
                    },
                    id: format!("ssh:logs_in/{name}"),
                    level: Level::Four,
                    origin: Origin::placed("ssh.users.keys", &granted.keys),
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
            .map(|first| crate::schema::at(&first.user)),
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
        let (id, argv) = allows(&account.name.value, false);
        out.push(Expectation {
            breaker: first_said(&format!("AllowUsers {}\n", account.name.value)),
            id,
            // sshd's own reading of its configuration for that account.
            level: Level::Two,
            origin: left_out.clone(),
            check: Check::CommandSucceeds { argv },
        });
    }

    // A generated pair means a private key existed on the build machine, and the
    // claim that none of it reached the image is `hardening:no_private_keys` --
    // asked of every image rather than only of this one, because a key in an
    // image is the same fault whoever put it there.

    out
}

/// Where a breaker says what sshd reads before anything else -- the
/// directory the configuration includes on its first line, Debian's and
/// Fedora's line, which upstream's file has not and atomos keeps as the
/// breakers' way in, held empty by the finished image's audit -- the first
/// value it reads of a setting being the one it keeps.
const FIRST: &str = "/etc/ssh/sshd_config.d/00-atomos-broken.conf";

/// A breaker that has sshd read `lines` before anything atomos wrote, and
/// takes them away (Q-230): its claim, sshd's own reading of its
/// configuration, meets another answer.
fn first_said(lines: &str) -> Breaker {
    Breaker::Commands {
        breaks: format!("printf %s {} > {FIRST}", super::quoted(lines)),
        mends: format!("rm {FIRST}"),
        outcome: Outcome::Otherwise,
    }
}

/// How an audit of the SSH server is broken: a weak MAC offered first --
/// SHA-1's, which an auditor warns of -- and the running server told. The
/// audit meets another answer: what it warns of.
pub(super) fn audit_broken() -> Breaker {
    sshd_told_first("MACs hmac-sha2-256-etm@openssh.com,hmac-sha1\n")
}

/// What breaks `ssh:identified/*`: Debian's default said first, so that the
/// server's identification names Debian and its package's revision again.
pub(super) fn identification_broken() -> Breaker {
    sshd_told_first("DebianBanner yes\n")
}

/// `lines` read by sshd before anything atomos wrote, and taken away
/// again (Q-230), and the running server told, where what it does for a
/// client is asked: it does what it read when it started, and its reload
/// starts it anew, with nothing it held of the clients before -- their
/// penalties among it. Its claim meets another answer: what the server
/// does then. A claim's breaker, and the breaker of a QEMU test that asks
/// the running server from outside: one way to break what `sshd` does.
#[must_use]
pub fn sshd_told_first(lines: &str) -> Breaker {
    let reloaded = format!("systemctl reload {SSH_UNIT}");
    Breaker::Commands {
        breaks: format!("printf %s {} > {FIRST} && {reloaded}", super::quoted(lines)),
        mends: format!("rm {FIRST} && {reloaded}"),
        outcome: Outcome::Otherwise,
    }
}

/// The keywords of the lines a breaker that sets the configuration aside
/// leaves of it: the `Include` of `/etc/ssh/sshd_config.d`, the breakers'
/// way in, and the host key,
/// without which `sshd -T` reads nothing at all -- so that a claim it breaks
/// fails for want of its own line, as sshd's reading of a configuration
/// without it, never for want of a configuration.
pub const SSH_KEPT_WHEN_SET_ASIDE: &[&str] = &["Include", "HostKey", "HostKeyAgent"];

/// Where a breaker keeps the configuration it set aside.
const ASIDE: &str = "/run/atomos-broken-sshd.conf";

/// A breaker that moves what the ssh module wrote aside, leaving
/// [`SSH_KEPT_WHEN_SET_ASIDE`]'s lines of it in its place, and puts it back.
/// Its claim, sshd's own reading of its configuration, meets another
/// answer.
fn set_aside() -> Breaker {
    let kept = SSH_KEPT_WHEN_SET_ASIDE.join("|");
    Breaker::Commands {
        breaks: format!(
            "mv {SSH_SERVER_CONFIGURATION} {ASIDE} && grep -E '^({kept}) ' {ASIDE} > \
             {SSH_SERVER_CONFIGURATION}"
        ),
        mends: format!("mv {ASIDE} {SSH_SERVER_CONFIGURATION}"),
        outcome: Outcome::Otherwise,
    }
}

/// Whether sshd, reading its configuration for a connection by this account,
/// has a line allowing exactly it -- or, with `allowed` false, has none. sshd
/// has to have read it: a configuration it refuses is not one that denies.
/// The claim's id, `ssh:allowed/<name>` or `ssh:denied/<name>`, and its
/// command.
fn allows(name: &str, allowed: bool) -> (String, Argv) {
    let (family, not) = if allowed {
        (Scripted::SshAllowed, "")
    } else {
        (Scripted::SshDenied, "! ")
    };
    family.claim(
        name,
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "read=$(sshd -T -C user={name}) && {not}printf '%s\\n' \"$read\" | grep -qx 'allowusers {name}'"
            ),
        ],
    )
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
            origin: Origin::placed("ssh.users.keys", key),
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
