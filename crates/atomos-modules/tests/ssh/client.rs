// SPDX-License-Identifier: Apache-2.0

//! The machine's own SSH client (D-20261229-0227, roadmap M4.317):
//! `/etc/ssh/ssh_config` written whole -- every part read from the
//! cryptography register's lists, and as the image's pinned OpenSSH reads it
//! -- a part of the SSH module's tests (`ssh.rs`), apart by its seam.

use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::rootfs::Owner;

use super::{
    CERTIFICATE, CLIENT_CONFIGURATION, CONFIGURATION, OpensshPackaging, PROJECT, REVOKED, WITHOUT,
    certified, certified_in,
};
use crate::common;
use crate::common::files::text;

/// `ssh -G`'s reading of the client's configuration `configuration` for
/// `host`, by the image's OpenSSH -- Debian's, pinned (decision 0077).
fn read_by_ssh(configuration: &std::path::Path, host: &str) -> String {
    let read = atomos_testkit::run::pinned("ssh")
        .arg("-G")
        .arg("-F")
        .arg(configuration)
        .arg(host)
        .output()
        .expect("unshare runs");
    let said = String::from_utf8_lossy(&read.stdout).into_owned();
    assert!(
        read.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&read.stderr)
    );
    said
}

/// The client's configuration the build writes for [`certified_excepting`],
/// laid in `at` for the image's OpenSSH to read: the file's text, its path,
/// and a name the project's `Host` block names -- its first pattern, a
/// wildcard's star made a machine's name.
pub(super) fn the_client_file_in(at: &std::path::Path) -> (String, std::path::PathBuf, String) {
    let image = common::build_config(&certified_excepting(), &OpensshPackaging::default());
    let client = text(&image, CLIENT_CONFIGURATION);
    let host = client
        .lines()
        .find_map(|line| line.strip_prefix("Host "))
        .and_then(|patterns| patterns.split_whitespace().next())
        .map_or_else(
            || panic!("no Host block:\n{client}"),
            |pattern| pattern.replace('*', "gw"),
        );
    let configuration = at.join("ssh_config");
    std::fs::write(&configuration, &client).expect("written");
    (client, configuration, host)
}

/// A directory of the test's own.
pub(super) fn own_directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("ssh-client")
        .tempdir()
        .expect("a directory of the test's own")
}

/// Every line of `expected` a whole line of `said`, `ssh -G`'s reading.
fn reads_every_line(said: &str, expected: &[String]) {
    for line in expected {
        assert!(
            said.lines().any(|read| read == line),
            "{line:?} in:\n{said}"
        );
    }
}

/// Verifies: REQ-SEC-253, REQ-CRYPTO-157, D-20261227-2253-12. Technique:
/// differential. Oracle: specification (the cryptography register's SSH
/// rows), read by the image's own OpenSSH.
///
/// The machine's own client, as the image's OpenSSH -- Debian's, pinned
/// (decision 0077) -- reads the file this build writes for it, `ssh -G`
/// for each kind of server: a name of the project's, every host key held
/// to the revocation list, by its certificate alone and the register's key
/// exchange, cipher and MAC; a server a declared exception names, the
/// classical exchanges after the register's; and any other server, the
/// register's key exchange alone and the register's ciphers and MACs
/// alone -- the whole line, so no `hmac-sha1` and no `umac-64` -- the
/// foreign signatures' host keys, an RSA key of 2048 bits at the least,
/// and a first key asked about. Broken by the file's `Host *` part left
/// out: OpenSSH's own defaults come back, a classical exchange and
/// `hmac-sha1` among them.
#[test]
#[ignore = "an oracle: needs the pinned ssh, and the mechanism stage runs it"]
fn the_image_s_openssh_reads_the_machine_s_client_file_for_every_kind_of_server() {
    use atomos_cryptography::policy::{
        SSH_FOREIGN_CIPHERS, SSH_FOREIGN_CLASSICAL, SSH_FOREIGN_HOST_KEYS, SSH_FOREIGN_MACS,
    };
    let ssh = atomos_cryptography::policy::SSH;
    let temporary = own_directory();
    let at = temporary.path();
    let (client, configuration, host) = the_client_file_in(at);
    reads_every_line(
        &read_by_ssh(&configuration, &host),
        &[
            "revokedhostkeys /etc/atomos/ssh-revoked-hosts.krl".to_owned(),
            "stricthostkeychecking true".to_owned(),
            format!("kexalgorithms {}", ssh.key_exchange),
            format!("ciphers {}", ssh.ciphers),
            format!("macs {}", ssh.macs),
        ],
    );
    reads_every_line(
        &read_by_ssh(&configuration, EXCEPTED),
        &[
            format!("kexalgorithms {SSH_FOREIGN_CLASSICAL}"),
            format!("ciphers {SSH_FOREIGN_CIPHERS}"),
            format!("macs {SSH_FOREIGN_MACS}"),
        ],
    );
    reads_every_line(
        &read_by_ssh(&configuration, "other.example.net"),
        &[
            format!("kexalgorithms {}", ssh.key_exchange),
            format!("ciphers {}", ssh.ciphers),
            format!("macs {}", ssh.macs),
            format!("hostkeyalgorithms {SSH_FOREIGN_HOST_KEYS}"),
            "requiredrsasize 2048".to_owned(),
            format!("pubkeyacceptedalgorithms {}", ssh.person_keys),
            "stricthostkeychecking ask".to_owned(),
            "hashknownhosts yes".to_owned(),
        ],
    );
    // The breaker: the `Host *` part left out.
    let broken = at.join("broken");
    let without = client
        .split_once("\nHost *\n")
        .map_or_else(|| panic!("no Host * part:\n{client}"), |(kept, _)| kept);
    std::fs::write(&broken, without).expect("written");
    let defaults = read_by_ssh(&broken, "other.example.net");
    let listed = |keyword: &str| -> Vec<String> {
        defaults
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{keyword} ")))
            .map_or_else(Vec::new, |list| {
                list.split(',').map(str::to_owned).collect()
            })
    };
    assert!(
        listed("kexalgorithms").contains(&"curve25519-sha256".to_owned())
            && listed("macs").contains(&"hmac-sha1".to_owned()),
        "OpenSSH's defaults did not come back:\n{defaults}"
    );
}

/// A server outside the project that a declared exception names, and the
/// project's file saying so.
pub(super) const EXCEPTED: &str = "legacy.example.net";

/// [`certified`], with a key revoked, of a project that names [`EXCEPTED`]
/// in a declared exception -- and a site, which the client never reads.
fn certified_excepting() -> atomos_config::schema::Config {
    certified_in(
        &format!(
            "{PROJECT}cryptographic_exceptions:\n  - server: ssh://{EXCEPTED}\n    allows: \
             classical_key_agreement\n  - server: s3.example.net\n    protocol: tls\n    allows: \
             classical_key_agreement\n  - served: time.home.arpa\n    allows: \
             classical_key_agreement\n"
        ),
        Some(CERTIFICATE),
        &[REVOKED],
    )
}

/// Verifies: REQ-CRYPTO-157, D-20261227-1555-8, D-20261227-2253-12, decision
/// 0268. Technique: partition -- every part the file has. Oracle:
/// specification (the cryptography register's lists, each read from the
/// policy).
///
/// OpenSSH's client's configuration, read whole: no `Include`; every host
/// key held to the revocation list; the project's machines by their
/// certificates alone and the register's lists, first; the server a
/// declared exception over SSH names, the classical exchanges, ciphers and
/// MACs after the register's -- not the one over TLS, nor the site;
/// and every other server the register's key exchange alone, its cipher and
/// MAC, an RSA key of the foreign signatures' bits at the least, a person's
/// key Ed25519 alone, and a first key asked about.
#[test]
fn the_client_s_configuration_is_written_whole_from_the_register_s_lists() {
    use atomos_cryptography::policy::{SSH, SSH_CLASSICAL, SSH_FOREIGN_CIPHERS, SSH_FOREIGN_MACS};
    let config = certified_excepting();
    let image = common::build_config(&config, &OpensshPackaging::default());
    let kex = SSH.key_exchange;
    assert_eq!(
        text(&image, CLIENT_CONFIGURATION),
        client_file(
            &trusting_the_project(),
            &format!(
                "\n# A declared exception over SSH, acknowledged: {EXCEPTED} has no \
                 post-quantum\n# exchange.\nHost {EXCEPTED}\n    KexAlgorithms \
                 {kex},{SSH_CLASSICAL}\n    Ciphers {SSH_FOREIGN_CIPHERS}\n    MACs \
                 {SSH_FOREIGN_MACS}\n"
            )
        )
    );
    let file = image.entry(CLIENT_CONFIGURATION).expect("there");
    assert_eq!((file.mode & 0o7777, file.owner), (0o644, Owner::ROOT));
}

/// Verifies: REQ-CRYPTO-157. Technique: partition -- OpenSSH's client named
/// in `packages` without the `ssh` block. Oracle: specification.
///
/// A client a package brings is told what every client of atomos's is: the
/// module's one step writes its configuration whole, with no machine of the
/// project in it, as the machine trusts no authority without the block.
#[test]
fn a_client_a_package_brings_is_written_whole_too() {
    let source = format!("{WITHOUT}packages: [openssh-client]\n");
    let config = common::on(PROJECT, &source);
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let said: Vec<String> = plan::steps_of(&plan, atomos_modules::ssh::ID)
        .iter()
        .map(|step| step.step.summary.clone())
        .collect();
    assert_eq!(said, ["Write OpenSSH's client configuration whole"]);
    let image = common::build_on(PROJECT, &source, &OpensshPackaging::default());
    assert_eq!(text(&image, CLIENT_CONFIGURATION), client_file("", ""));
    assert!(!image.exists(CONFIGURATION), "no server, closed or not");
}

/// The client's configuration whole, the header, the names hashed, the
/// part `trusting` -- a revocation list's and the project's machines' --
/// and every other server's: as the policy's lists make it.
pub(super) fn client_file(trusting: &str, excepting: &str) -> String {
    use atomos_cryptography::policy::{FOREIGN_SIGNATURES, SSH};
    format!(
        "# Written by atomos: OpenSSH's client, written whole (decision 0268, \
         D-20261227-1555-8, D-20261227-2253-12).\n# Changes here are replaced on the next \
         build; change the configuration instead.\n# A disclosed home lists no server its \
         person reaches: what known_hosts\n# learns is a hash of each name.\nHashKnownHosts \
         yes\n{trusting}{excepting}\n# Every other server: the register's lists, a classical \
         exchange never.\nHost *\n    KexAlgorithms {}\n    Ciphers {}\n    MACs {}\n    \
         RequiredRSASize {}\n    PubkeyAcceptedAlgorithms {}\n    StrictHostKeyChecking ask\n",
        SSH.key_exchange, SSH.ciphers, SSH.macs, FOREIGN_SIGNATURES.rsa_floor, SSH.person_keys
    )
}

/// The revocation list's part of the client's configuration.
const CLIENT_REVOKING: &str = "\n# Every host key the project revoked is refused, whoever asks \
                               for it.\nRevokedHostKeys /etc/atomos/ssh-revoked-hosts.krl\n";

/// Verifies: REQ-SEC-253, D-20261227-1555-8. Technique: boundary -- an
/// authority trusted, no name of a machine of the project's. Oracle:
/// specification.
///
/// A project whose machines are named by their classes alone gives the
/// client no `Host` block of its own, yet every host key the client is
/// shown is held to the revocation list all the same: the list is the
/// authority's, not its names'.
#[test]
fn a_client_trusting_the_authority_holds_every_key_to_the_list_with_no_name_of_the_project_s() {
    let mut config = certified(Some(CERTIFICATE), &[REVOKED]);
    config.ssh_hosts.patterns.clear();
    let image = common::build_config(&config, &OpensshPackaging::default());
    assert_eq!(
        text(&image, CLIENT_CONFIGURATION),
        client_file(CLIENT_REVOKING, "")
    );
}

/// Verifies: REQ-CRYPTO-157, D-20261227-2253-12, decision 0268. Technique:
/// partition -- a server an exception over SSH names that the project's
/// patterns take. Oracle: OpenSSH reads the first `Host` block that matches
/// a name (`ssh_config(5)`), and the project's comes first.
///
/// A server of the project's names excepted over SSH is a machine of the
/// project's to the client, taken by its certificate and the register's
/// lists: no `Host` block of its own is written for it, which OpenSSH would
/// never read.
#[test]
fn a_server_the_project_s_patterns_take_gets_no_block_of_an_exception() {
    let config = certified_in(
        &format!(
            "{PROJECT}cryptographic_exceptions:\n  - server: ssh://printer.home.arpa\n    \
             allows: classical_key_agreement\n"
        ),
        Some(CERTIFICATE),
        &[REVOKED],
    );
    let image = common::build_config(&config, &OpensshPackaging::default());
    assert_eq!(
        text(&image, CLIENT_CONFIGURATION),
        client_file(&trusting_the_project(), "")
    );
}

/// The part of the client's configuration of a machine that trusts the
/// project's authority, whose machines are `*.home.arpa`: the revocation
/// list, then the project's `Host` block, each line read from the policy.
fn trusting_the_project() -> String {
    use atomos_cryptography::policy::SSH;
    format!(
        "{CLIENT_REVOKING}\n# The project's machines, by their certificates alone and the \
         register's lists.\nHost *.home.arpa\n    StrictHostKeyChecking yes\n    \
         HostKeyAlgorithms {}\n    CASignatureAlgorithms {}\n    PubkeyAcceptedAlgorithms \
         {}\n    KexAlgorithms {}\n    Ciphers {}\n    MACs {}\n",
        SSH.host_keys, SSH.authorities, SSH.person_keys, SSH.key_exchange, SSH.ciphers, SSH.macs
    )
}

/// An `sshd` of the pinned OpenSSH in `at` that offers a classical key
/// exchange alone, `curve25519-sha256`, on a port of 127.0.0.1 proven its
/// own: the server, its port and the file its words go to.
pub(super) fn classical_server(
    at: &std::path::Path,
) -> (std::process::Child, u16, std::path::PathBuf) {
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
