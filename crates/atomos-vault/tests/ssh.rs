// SPDX-License-Identifier: Apache-2.0

//! The project's SSH host certificates and revocation list held to OpenSSH
//! itself (decision 0268): `ssh-keygen` reads each as atomos writes it, and
//! Debian's `sshd` shows a certificate atomos issued to Debian's `ssh`, which
//! takes the host by it -- a machine re-keyed and certified again taken
//! too, a key the authority did not certify refused, and a revoked one
//! refused, by the revocation list and by `@revoked`. Each program is the
//! one an image installs, Debian's, pinned and laid over the machine's own in
//! a namespace of the test's own -- never the machine's (decision 0077).

use std::path::Path;
use std::process::Output;

use atomos_vault::administrator::PublicKey;
use atomos_vault::ssh::{HostAuthority, HostCertificate, Issuing, revocation_list};

/// What `ssh -v` says once it took a host by its certificate.
const TAKEN: &str = "is known and matches the ED25519-CERT host certificate";

/// A host key made by the pinned `ssh-keygen` at `at/name`: its private file, and its
/// public half as atomos reads it.
fn host_key(at: &Path, name: &str) -> PublicKey {
    let made = atomos_testkit::run::pinned("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f"])
        .arg(at.join(name))
        .output()
        .expect("unshare runs");
    assert!(made.status.success(), "{made:?}");
    let line = std::fs::read_to_string(at.join(format!("{name}.pub"))).expect("its public half");
    atomos_vault::ssh::host_key(&line).expect("an Ed25519 key")
}

/// `authority`'s certificate for `key`, as gw01 and gw01.office.example.com,
/// issued now and kept at `at/name-cert.pub`.
fn certified(authority: &HostAuthority, key: &PublicKey, at: &Path, name: &str) -> HostCertificate {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let certificate = HostCertificate::issued(
        authority,
        &Issuing {
            key: key.clone(),
            names: vec!["gw01".to_owned(), "gw01.office.example.com".to_owned()],
            serial: 42,
            id: "gw01.office.example.com".to_owned(),
            at: now,
        },
    )
    .expect("issued");
    std::fs::write(
        at.join(format!("{name}-cert.pub")),
        format!("{certificate}\n"),
    )
    .expect("written");
    certificate
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Verifies: a key's line as OpenSSH's `ssh-keygen` wrote it -- a real
/// sample, the fixtures' signer -- is read by the one canonical reader of
/// base64, as the line of a host's key and as an administrator's alike.
/// Technique: specification-based, on a captured sample. Oracle: the line
/// itself, written back the same.
#[test]
fn a_key_line_ssh_keygen_wrote_is_read_and_written_back_the_same() {
    let line = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/commits/signer.pub"),
    )
    .expect("the sample");
    let key = atomos_vault::ssh::host_key(&line).expect("an Ed25519 key");
    assert_eq!(key, PublicKey::read(&line).expect("an administrator's key"));
    assert_eq!(key.to_string(), line.trim_end());
}

#[test]
#[ignore = "an oracle: needs the pinned /usr/sbin/sshd, ssh and ssh-keygen, and the mechanism stage runs it"]
fn openssh_reads_the_certificate_and_the_revocation_list_atomos_writes() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-ssh-certificate-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    let authority = HostAuthority::made().expect("an authority");
    let key = host_key(at, "host");
    let issued = certified(&authority, &key, at, "host");

    let listed = atomos_testkit::run::pinned("ssh-keygen")
        .arg("-L")
        .arg("-f")
        .arg(at.join("host-cert.pub"))
        .output()
        .expect("unshare runs");
    let listing = said(&listed);
    assert!(listed.status.success(), "{listing}");
    for line in [
        "Type: ssh-ed25519-cert-v01@openssh.com host certificate".to_owned(),
        format!("Public key: ED25519-CERT {}", key.fingerprint()),
        format!(
            "Signing CA: ED25519 {}",
            authority.public().expect("public").fingerprint()
        ),
        "Key ID: \"gw01.office.example.com\"".to_owned(),
        "Serial: 42".to_owned(),
        "gw01.office.example.com".to_owned(),
        "Critical Options: (none)".to_owned(),
        "Extensions: (none)".to_owned(),
    ] {
        assert!(listing.contains(&line), "{line:?} is not in:\n{listing}");
    }
    assert_eq!(
        HostCertificate::read(&std::fs::read_to_string(at.join("host-cert.pub")).expect("read"))
            .expect("read back"),
        issued
    );

    // And one `ssh-keygen -s` issued, read as OpenSSH wrote it.
    let signer = at.join("ca");
    let made = atomos_testkit::run::pinned("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f"])
        .arg(&signer)
        .output()
        .expect("unshare runs");
    assert!(made.status.success(), "{made:?}");
    let issued_by_openssh = atomos_testkit::run::pinned("ssh-keygen")
        .args(["-q", "-s"])
        .arg(&signer)
        .args(["-h", "-I", "files", "-n", "files,files.lan", "-z", "7"])
        .args(["-V", "20261222:20271222"])
        .arg(at.join("host.pub"))
        .output()
        .expect("unshare runs");
    assert!(
        issued_by_openssh.status.success(),
        "{}",
        said(&issued_by_openssh)
    );
    let theirs =
        HostCertificate::read(&std::fs::read_to_string(at.join("host-cert.pub")).expect("read"))
            .expect("a certificate ssh-keygen issued reads");
    assert_eq!(theirs.key(), &key);
    assert_eq!(theirs.serial(), 7);
    assert_eq!(theirs.id(), "files");
    assert_eq!(theirs.principals(), ["files", "files.lan"]);
    let ca = std::fs::read_to_string(signer.with_extension("pub")).expect("its public half");
    assert_eq!(
        theirs.authority(),
        &atomos_vault::ssh::host_key(&ca).expect("a key")
    );
    certified(&authority, &key, at, "host");

    // The list, asked of by `ssh-keygen -Q`: the key revoked, and every
    // certificate of it; another key not.
    host_key(at, "other");
    std::fs::write(
        at.join("revoked.krl"),
        revocation_list(std::slice::from_ref(&key), "office").expect("a list"),
    )
    .expect("written");
    let queried = |file: &str| {
        atomos_testkit::run::pinned("ssh-keygen")
            .args(["-Q", "-f"])
            .arg(at.join("revoked.krl"))
            .arg(at.join(file))
            .output()
            .expect("unshare runs")
    };
    for revoked in ["host.pub", "host-cert.pub"] {
        let asked = queried(revoked);
        assert!(
            said(&asked).contains("REVOKED"),
            "{revoked}: {}",
            said(&asked)
        );
    }
    let asked = queried("other.pub");
    assert!(
        asked.status.success() && said(&asked).contains(": ok"),
        "{}",
        said(&asked)
    );
}

/// The pinned `sshd` on a port proven its own, its host key `key` and,
/// where named, its certificate `certificate`, as atomos's fragment names
/// both, and what the pinned `ssh -v` said, connecting as `gw01` with
/// `known_hosts` and the revocation list `revoked` where one is given.
fn connected(
    at: &Path,
    (key, certificate): (&str, Option<&str>),
    revoked: Option<&Path>,
) -> String {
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
                     AuthenticationMethods publickey\nHostKey {}\n{}",
                    at.join("sshd.pid").display(),
                    at.join(key).display(),
                    certificate.map_or_else(String::new, |certificate| format!(
                        "HostCertificate {}\n",
                        at.join(certificate).display()
                    ))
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
    let (mut sshd, port) = sshd.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut ssh = atomos_testkit::run::pinned("ssh");
    ssh.args(["-v", "-F", "none", "-o", "BatchMode=yes"])
        .args([
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "IdentityAgent=none",
        ])
        .args([
            "-o",
            "IdentityFile=/dev/null",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
        ])
        .args(["-o", "ConnectTimeout=10", "-o", "HostKeyAlias=gw01"])
        .arg("-o")
        .arg(format!(
            "UserKnownHostsFile={}",
            at.join("known_hosts").display()
        ));
    if let Some(revoked) = revoked {
        ssh.arg("-o")
            .arg(format!("RevokedHostKeys={}", revoked.display()));
    }
    let output = ssh
        .args(["-p", &port.to_string(), "-l", "nobody", "127.0.0.1", "true"])
        .output()
        .expect("unshare runs");
    let _ = sshd.kill();
    let _ = sshd.wait();
    said(&output)
}

#[test]
#[ignore = "an oracle: needs the pinned /usr/sbin/sshd, ssh and ssh-keygen, and the mechanism stage runs it"]
fn openssh_takes_a_host_by_its_certificate_and_refuses_a_foreign_or_revoked_key() {
    let temporary = atomos_testkit::shallow::directory("ssh-certificate")
        .expect("a directory of the test's own");
    let at = temporary.path();
    let authority = HostAuthority::made().expect("an authority");
    let public = authority.public().expect("public");
    std::fs::write(
        at.join("known_hosts"),
        format!("@cert-authority gw01,*.office.example.com {public}\n"),
    )
    .expect("written");

    // Taken by its certificate, never asked.
    let first = host_key(at, "first");
    certified(&authority, &first, at, "first");
    let taken = connected(at, ("first", Some("first-cert.pub")), None);
    assert!(taken.contains(TAKEN), "{taken}");

    // Re-keyed and certified again: taken by the one line all the same.
    let second = host_key(at, "second");
    certified(&authority, &second, at, "second");
    let rekeyed = connected(at, ("second", Some("second-cert.pub")), None);
    assert!(rekeyed.contains(TAKEN), "{rekeyed}");

    // A key the authority did not certify -- the first key with no
    // certificate, or one certified by another authority -- refused.
    let bare = connected(at, ("first", None), None);
    assert!(
        !bare.contains(TAKEN) && bare.contains("Host key verification failed"),
        "{bare}"
    );
    let impostor = HostAuthority::made().expect("another authority");
    let foreign = host_key(at, "foreign");
    certified(&impostor, &foreign, at, "foreign");
    let forged = connected(at, ("foreign", Some("foreign-cert.pub")), None);
    assert!(
        !forged.contains(TAKEN) && forged.contains("Host key verification failed"),
        "{forged}"
    );

    // Revoked: by the list every machine carries, and by the line `atomos
    // ssh trust` writes on an administrator's computer.
    std::fs::write(
        at.join("revoked.krl"),
        revocation_list(std::slice::from_ref(&first), "office").expect("a list"),
    )
    .expect("written");
    let listed = connected(
        at,
        ("first", Some("first-cert.pub")),
        Some(&at.join("revoked.krl")),
    );
    assert!(
        listed.contains("revoked by file") && listed.contains("Host key verification failed"),
        "{listed}"
    );
    let still = connected(
        at,
        ("second", Some("second-cert.pub")),
        Some(&at.join("revoked.krl")),
    );
    assert!(still.contains(TAKEN), "a key not revoked is taken: {still}");
    std::fs::write(
        at.join("known_hosts"),
        format!("@cert-authority gw01,*.office.example.com {public}\n@revoked * {first}\n"),
    )
    .expect("written");
    let marked = connected(at, ("first", Some("first-cert.pub")), None);
    assert!(
        marked.contains("was revoked") && marked.contains("Host key verification failed"),
        "{marked}"
    );
}
