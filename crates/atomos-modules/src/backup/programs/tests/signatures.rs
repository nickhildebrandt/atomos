// SPDX-License-Identifier: Apache-2.0

//! The signature a snapshot carries, verified by OpenSSH's own
//! `ssh-keygen`, pinned, as a restore's check verifies it.

use super::{MONDAY, Machine, days_after, site, snapshotted};

/// Whether OpenSSH's pinned `ssh-keygen` verifies `signed`, a
/// snapshot's `atomos:backup-signed` -- the base64 of an SSHSIG
/// signature, armoured again as `ssh-keygen` writes it -- over
/// `message`, as the machine `files` signed in the namespace
/// `atomos-backup`, by the machine's allowed signers.
fn verified(machine: &Machine, message: &str, signed: &str) -> bool {
    let mut armoured = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for line in signed.as_bytes().chunks(70) {
        armoured.push_str(&String::from_utf8_lossy(line));
        armoured.push('\n');
    }
    armoured.push_str("-----END SSH SIGNATURE-----\n");
    machine.write("signed", &armoured);
    machine.write("message", message);
    atomos_testkit::run::pinned("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(machine.at().join("etc/allowed_signers"))
        .args(["-I", "files", "-n", "atomos-backup", "-s"])
        .arg(machine.at().join("signed"))
        .stdin(std::fs::File::open(machine.at().join("message")).expect("opened"))
        .status()
        .expect("unshare runs")
        .success()
}

#[test]
#[ignore = "an oracle: needs the pinned ssh-keygen and env, and the mechanism stage runs it"]
fn openssh_verifies_the_signature_a_snapshot_carries_and_refuses_one_changed() {
    let (mut machine, _hub) = site();
    // OpenSSH's own `ssh-keygen` in the stand-in's place -- the
    // image's, Debian's, pinned, which the machine's programs find
    // once they run over the environment -- and a key of its making
    // that the machine signs with.
    std::fs::remove_file(machine.at().join("bin/ssh-keygen")).expect("removed");
    machine.pinned = true;
    let key = machine.at().join("keys/key");
    std::fs::remove_file(&key).expect("removed");
    let made = atomos_testkit::run::pinned("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "files", "-f"])
        .arg(&key)
        .status()
        .expect("unshare runs");
    assert!(made.success());
    let public = std::fs::read_to_string(key.with_extension("pub")).expect("read");
    let public: Vec<&str> = public.split_whitespace().take(2).collect();
    machine.write(
        "etc/allowed_signers",
        &format!("files namespaces=\"atomos-backup\" {}\n", public.join(" ")),
    );
    snapshotted(&machine, MONDAY);
    snapshotted(&machine, days_after(MONDAY, 1, "20261216T020000Z"));
    // What the machine signed: the snapshot's name and GUID, which a
    // restore's check verifies by the same signers.
    let snapshot = "data/srv@atomos-20261216T020000Z";
    let message = format!(
        "atomos-backup files {snapshot} {}\n",
        machine.property(snapshot, "guid")
    );
    let signed = machine.property(snapshot, "atomos:backup-signed");
    assert!(verified(&machine, &message, &signed), "{signed}");
    // Another snapshot's GUID: refused.
    let other = format!(
        "atomos-backup files {snapshot} {}\n",
        machine.property("data/srv@atomos-20261215T020000Z", "guid")
    );
    assert!(!verified(&machine, &other, &signed));
    // One character of it changed: refused.
    let middle = signed.len() / 2;
    let flipped = if &signed[middle..=middle] == "A" {
        "B"
    } else {
        "A"
    };
    let changed = format!("{}{flipped}{}", &signed[..middle], &signed[middle + 1..]);
    assert!(!verified(&machine, &message, &changed));
}
