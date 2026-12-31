// SPDX-License-Identifier: Apache-2.0

//! The SSH algorithms a running machine agrees: the cryptography register's
//! lists, each whole, and nothing else (roadmap M4.24) -- as its server
//! offers them, and as its own client asks every server for them, an older
//! exchange only towards the server a declared exception over SSH names
//! (D-20261227-2253-12).

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::login::{
    a_machine_of_its_project_to_log_in_to, client_options, logged_in_as,
};
use crate::common::administrator::{Acknowledged, acknowledging};

/// The server outside the project the machine's project names in a
/// declared exception.
const EXCEPTED: &str = "legacy.example.net";

/// Verifies: REQ-SEC-253, REQ-LOGIN-97. Technique: partition. Oracle:
/// specification (the cryptography register's SSH rows).
///
/// SSH's algorithms on a running machine, each asked by OpenSSH's own
/// client: `sshd`'s own reading names the register's lists, each whole; a
/// client that asks for exactly the register's key exchange, cipher and MAC
/// logs in; a client limited to NTRU Prime's hybrid -- what `sshd` offered
/// beside ML-KEM's before the register's lists were built -- finds no key
/// exchange to agree, and is shown what the server offers, the register's
/// key exchange alone; and one limited to AES-128 in GCM finds no cipher.
///
/// Verifies: REQ-CRYPTO-157. And the machine's own client, as its OpenSSH
/// reads `/etc/ssh/ssh_config` (`ssh -G`, root's): a server outside the
/// project asked for the register's key exchange alone -- no classical
/// exchange, no `hmac-sha1`, no `umac-64` -- and the server its project
/// names in an acknowledged exception over SSH for the classical
/// exchanges, ciphers and MACs after it; broken by the file's `Host *` part left out, which brings OpenSSH's
/// own twelve back.
#[test]
fn a_machine_s_ssh_agrees_the_register_s_algorithms_alone() {
    let ssh = atomos_cryptography::policy::SSH;
    // The machine to log in to, given what `a_machine_to_log_in_to` gives
    // it, or what its image needs where that is more.
    let _machines = qemu::declared(Machines::of(
        1,
        crate::acceptance::login::MEMORY.max(image_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (machine, port, key) =
        a_machine_of_its_project_to_log_in_to(&at, crate::acceptance::login::MEMORY, excepting);
    let (read, said) = logged_in_as("root", port, &at.join("keys/ssh-root"), "sshd -T");
    assert!(read, "sshd -T was not read: {said}");
    for (keyword, list) in [
        ("kexalgorithms", ssh.key_exchange),
        ("ciphers", ssh.ciphers),
        ("macs", ssh.macs),
        ("hostkeyalgorithms", ssh.host_keys),
        ("pubkeyacceptedalgorithms", ssh.person_keys),
        ("casignaturealgorithms", ssh.authorities),
    ] {
        let line = format!("{keyword} {list}");
        assert!(
            said.lines().any(|read| read == line),
            "sshd does not read {line:?}:\n{said}"
        );
    }
    // A client of OpenSSH's, told what to offer, as ada.
    let asked = |options: &[String]| {
        let tried = atomos_testkit::run::command("ssh")
            .arg("-i")
            .arg(&key)
            .args(client_options(port))
            .args(options.iter().flat_map(|option| ["-o", option]))
            .args(["ada@127.0.0.1", "true"])
            .stdin(std::process::Stdio::null())
            .output()
            .expect("ssh runs; the effect stage checks that it is installed");
        (
            tried.status.success(),
            String::from_utf8_lossy(&tried.stderr).into_owned(),
        )
    };
    let (logged, told) = asked(&[
        format!("KexAlgorithms={}", ssh.key_exchange),
        format!("Ciphers={}", ssh.ciphers),
        format!("MACs={}", ssh.macs),
    ]);
    assert!(
        logged,
        "a client of the register's lists did not log in:\n{told}"
    );
    // What the server offers, as the client that agreed nothing is shown
    // it: its key exchanges or its ciphers, after what OpenSSH says among
    // its key exchanges and is none -- that it takes extensions, and holds
    // the exchange strict against the Terrapin attack.
    let offered = |told: &str, what: &str| -> Option<Vec<String>> {
        let offer = told
            .lines()
            .find_map(|line| {
                line.split_once(&format!(": no matching {what} found. Their offer: "))
            })?
            .1;
        Some(
            offer
                .split(',')
                .filter(|name| !["ext-info-s", "kex-strict-s-v00@openssh.com"].contains(name))
                .map(str::to_owned)
                .collect(),
        )
    };
    for (option, what, list) in [
        (
            "KexAlgorithms=sntrup761x25519-sha512",
            "key exchange method",
            ssh.key_exchange,
        ),
        ("Ciphers=aes128-gcm@openssh.com", "cipher", ssh.ciphers),
    ] {
        let (logged, told) = asked(&[option.to_owned()]);
        assert!(!logged, "a client limited to {option} logged in:\n{told}");
        assert_eq!(
            offered(&told, what),
            Some(list.split(',').map(str::to_owned).collect::<Vec<_>>()),
            "a client limited to {option} was not refused for want of a {what}:\n{told}"
        );
    }
    the_machine_s_own_client_reads_its_configuration(port, &at.join("keys/ssh-root"));
    drop(machine);
}

/// The project of the machine under test, `project`, names [`EXCEPTED`] in
/// a declared exception, and acknowledges it until the last day it may: a
/// year ahead (Q-412).
fn excepting(project: &std::path::Path) {
    const BECAUSE: &str = "the test asks how the machine's SSH client reads the exception";
    let file = project.join(atomos_config::project::FILE);
    let text = std::fs::read_to_string(&file).expect("the project");
    std::fs::write(
        &file,
        format!(
            "{text}\ncryptographic_exceptions:\n  - server: ssh://{EXCEPTED}\n    allows: \
             classical_key_agreement\n"
        ),
    )
    .expect("written");
    acknowledging(
        project,
        "bounded.atomos.yaml",
        &[Acknowledged {
            warning: "older-cryptography-excepted",
            because: BECAUSE,
        }],
    );
    let until = atomos_vault::administrator::Day::today()
        .days_later(atomos_config::warnings::EXCEPTION_REVIEWED_WITHIN);
    let acknowledged = std::fs::read_to_string(&file).expect("the project");
    let ending: String = acknowledged
        .lines()
        .map(|line| {
            let kept = line.trim_start();
            if kept == format!("because: {BECAUSE}") {
                let indent = &line[..line.len() - kept.len()];
                format!("{line}\n{indent}expires: {until}\n")
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    std::fs::write(&file, ending).expect("written");
}

/// The machine's own client, as its OpenSSH reads `/etc/ssh/ssh_config`
/// (`ssh -G`, as root, logged in on `port` by the key `root`): a server
/// outside the project asked for the register's key exchange, cipher and
/// MAC alone -- each line whole, so no classical exchange, no `hmac-sha1`
/// and no `umac-64` -- and the server [`EXCEPTED`], excepted over SSH, for
/// the classical exchanges, ciphers and MACs after it. Broken by the file's
/// `Host *` part left out, and put back.
fn the_machine_s_own_client_reads_its_configuration(port: u16, root: &std::path::Path) {
    use atomos_cryptography::policy::{
        SSH_FOREIGN_CIPHERS, SSH_FOREIGN_CLASSICAL, SSH_FOREIGN_MACS,
    };
    let ssh = atomos_cryptography::policy::SSH;
    let read = |script: &str| {
        let (read, said) = logged_in_as("root", port, root, script);
        assert!(read, "{script}: {said}");
        said
    };
    let outside = read("ssh -G other.example.net");
    for line in [
        format!("kexalgorithms {}", ssh.key_exchange),
        format!("ciphers {}", ssh.ciphers),
        format!("macs {}", ssh.macs),
        "requiredrsasize 2048".to_owned(),
        "stricthostkeychecking ask".to_owned(),
        "hashknownhosts yes".to_owned(),
    ] {
        assert!(
            outside.lines().any(|said| said == line),
            "the client does not read {line:?} for a server outside the project:\n{outside}"
        );
    }
    let excepted = read(&format!("ssh -G {EXCEPTED}"));
    for line in [
        format!("kexalgorithms {SSH_FOREIGN_CLASSICAL}"),
        format!("ciphers {SSH_FOREIGN_CIPHERS}"),
        format!("macs {SSH_FOREIGN_MACS}"),
    ] {
        assert!(
            excepted.lines().any(|said| said == line),
            "the server the exception names is not asked for {line:?}:\n{excepted}"
        );
    }
    // The breaker: the `Host *` part left out, and put back.
    let broken = read(
        "cp /etc/ssh/ssh_config /run/ssh_config.whole && sed '/^Host \\*$/,$d' \
         /run/ssh_config.whole > /etc/ssh/ssh_config && ssh -G other.example.net; \
         mv /run/ssh_config.whole /etc/ssh/ssh_config",
    );
    let offered: Vec<&str> = broken
        .lines()
        .find_map(|line| line.strip_prefix("kexalgorithms "))
        .map_or_else(Vec::new, |list| list.split(',').collect());
    assert!(
        offered.contains(&"curve25519-sha256") && offered.len() > 1,
        "OpenSSH's own key exchanges did not come back without the Host * part:\n{broken}"
    );
    let mended = read("ssh -G other.example.net");
    assert!(
        mended
            .lines()
            .any(|said| said == format!("kexalgorithms {}", ssh.key_exchange)),
        "the configuration was not put back:\n{mended}"
    );
}
