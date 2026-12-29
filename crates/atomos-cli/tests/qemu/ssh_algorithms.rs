// SPDX-License-Identifier: Apache-2.0

//! The SSH algorithms a running machine agrees: the cryptography register's
//! lists, each whole, and nothing else (roadmap M4.24).

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::login::{a_machine_to_log_in_to, client_options, logged_in_as};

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
    let (machine, port, key) = a_machine_to_log_in_to(&at);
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
    drop(machine);
}
