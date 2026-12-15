// SPDX-License-Identifier: Apache-2.0

//! A machine with a pool (decision 0054, M19.2, M19.4): OpenZFS built for
//! the image's kernel and signed with the db key loads under Secure Boot,
//! and the pool the first start creates is imported and mounted by the
//! image's own units. And its journal, kept on the pool, is sealed (Q-439):
//! an administrator verifies it with the key the machine escrowed to them,
//! and a file changed after it was sealed fails.

use std::path::{Path, PathBuf};

use atomos_testkit::qemu::{Card, Disk, Machine, plain};
use atomos_testkit::timeout::Timeout;
use atomos_vault::administrator::PrivateKey;
use atomos_vault::sealing::{self, ESCROW};
use secrecy::SecretBox;

use super::booted::{every_claim_it_makes_about_itself, tail};
use super::building::{
    built_answering, created_on_its_member, enrolled_firmware, output, signing_keys, started_from,
};
use super::kept::{vault_secret, with_ssh_forwarded};
use super::login::logged_in_as;
use super::vaulted::{PASSPHRASE, atomos_typed};
use super::vm::{changed_in_its_project, common_name, every_pool_claim_holds, root_logs_in};

/// A virtual machine with a pool, which gets OpenZFS, that root logs in to
/// by the key its build made, and whose vault its hypervisor opens.
const POOLED_CONFIGURATION: &str = "data/machines/pooled/pooled.atomos.yaml";

/// The pooled machine built in `at` and booted under Secure Boot, once
/// every claim it makes about itself held and root logs in: the machine,
/// the port its SSH is reached at, root's key, and what it said.
fn booted_on_its_pool(at: &Path) -> (Machine, u16, PathBuf, String) {
    let configuration = changed_in_its_project(at, POOLED_CONFIGURATION, |fixture| fixture);
    atomos_typed(
        &[
            "admin".as_ref(),
            "init".as_ref(),
            at.as_os_str(),
            "tester".as_ref(),
        ],
        &[PASSPHRASE, PASSPHRASE],
    );
    signing_keys(&at.join("keys"));
    // Built for a test: the image made from it for one is signed with the
    // same key, as the signed image's test signs its own.
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(at, "passphrase_pooled");
    let (machine, port) = with_ssh_forwarded(|netdev| {
        Machine::boot_disk_credited(
            &enrolled_firmware(&at.join("keys"), at),
            Disk::of(&started_from(at)).asked(at),
            at,
            2048,
            &[Card {
                mac: "52:54:00:00:04:03",
                netdev,
                slot: Some(0x10),
            }],
            &[("atomos.vault", own.as_str())],
        )
    });
    let said = plain(&machine.until(&["TESTD summary"], Timeout::Boot.duration()));
    every_claim_it_makes_about_itself(&said, &[], 20);
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    (machine, port, root, said)
}

/// The pooled machine built in `at` and booted under Secure Boot: every claim
/// it makes about itself holds, OpenZFS loads signed by the db key and of
/// one build with its programs, nothing is tainted as unsigned, and the pool
/// its first start created is mounted, every claim about it holding.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn loads_the_openzfs_its_build_signed(at: &Path) {
    let (machine, port, root, said) = booted_on_its_pool(at);
    assert!(
        said.contains("Secure boot enabled"),
        "the kernel did not find Secure Boot on:\n{}",
        tail(&said)
    );

    let (loaded, answered) = logged_in_as(
        "root",
        port,
        &root,
        "set -e; modprobe zfs; echo \"version $(cat /sys/module/zfs/version)\"; \
         echo \"signer $(modinfo -F signer zfs)\"; echo \"tainted $(cat /proc/sys/kernel/tainted)\"; \
         echo \"enforced $(cat /sys/module/module/parameters/sig_enforce)\"; zpool version",
    );
    assert!(
        loaded,
        "zfs did not load:\n{answered}\n{}",
        tail(&plain(&machine.said()))
    );
    let line = |name: &str| {
        answered
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name} ")))
            .unwrap_or_else(|| panic!("no {name}:\n{answered}"))
            .trim()
            .to_owned()
    };
    assert!(line("version").starts_with("2.4.5"), "{answered}");
    assert_eq!(line("enforced"), "Y", "{answered}");
    assert_eq!(
        line("signer"),
        common_name(&at.join("keys/secure-boot-db.crt").display().to_string()),
        "signed by the db key"
    );
    // TAINT_UNSIGNED_MODULE, `E`: a module that loaded without a signature
    // the kernel believes. OpenZFS taints as out of tree and by its licence,
    // which says nothing of its signature.
    let tainted: u64 = line("tainted").parse().expect("a number");
    assert_eq!(
        tainted & (1 << 13),
        0,
        "a module loaded unsigned: {tainted}"
    );
    assert!(
        answered.contains("zfs-2.4.5") && answered.contains("zfs-kmod-2.4.5"),
        "the programs and the module are not of one build:\n{answered}"
    );

    // M19.4 and Q-370: the pool created at this first start on the
    // partition the build marked, imported and mounted by the image's own
    // units under Secure Boot: every claim about it holds, its scrub and its
    // trim run under their confinement among them.
    created_on_its_member(&said, "data", &output(at, "qcow2"), "/dev/vda");
    let (mounted, answered) = logged_in_as("root", port, &root, "findmnt -n -o SOURCE,FSTYPE /srv");
    assert!(
        mounted && answered.contains("data/srv zfs"),
        "not mounted:\n{answered}"
    );
    every_pool_claim_holds(&said);
    drop(machine);
}

/// What `script` says, run by root on the machine through `port` with
/// `root`'s key, held to have run.
fn as_root(port: u16, root: &Path, script: &str) -> String {
    let (ran, said) = logged_in_as("root", port, root, script);
    assert!(ran, "root's script did not run:\n{script}\n{said}");
    said
}

/// The pooled machine built in `at`, its journal sealed (Q-439, decision
/// 0083): the claims `journal:sealed` and
/// `journal:sealing_key_never_snapshotted` held at its first start; the escrow
/// beside the journal held to the SHA-256 its console showed then -- the
/// record off the machine -- and opened by the administrator the project
/// admits, off the machine, with the key `atomos admin init` made; and
/// `journalctl` on the machine verifying every file put away with the key it
/// gives back, each sealed to its last entry and continuously. Then the
/// breakers, where only the seal notices: in a copy of a file put away, an
/// entry's time a microsecond off, which `journalctl` still reads, fails at
/// the tag that seals it; and a key of another pair verifies nothing.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn seals_its_journal_against_a_changed_file(at: &Path) {
    use atomos_testkit::sealed::{TAG_FAILED, another_key, realtime_flipped};
    let (machine, port, root, said) = booted_on_its_pool(at);
    // Sealed, and no copy of the key anywhere on the machine (Q-454).
    for claim in ["journal:sealed", "journal:sealing_key_never_snapshotted"] {
        assert!(
            super::booted::reported(&said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&said)
        );
    }
    let recorded = said
        .lines()
        .find_map(|line| {
            let (_, rest) = line.split_once("SHA-256 SHA256:")?;
            let (digest, _) = rest.split_once(',')?;
            Some(format!("SHA256:{digest}"))
        })
        .unwrap_or_else(|| {
            panic!(
                "the console showed no SHA-256 of the escrow:\n{}",
                tail(&said)
            )
        });
    let own = "/var/log/journal/$(cat /etc/machine-id)";
    let escrow = as_root(port, &root, &format!("cat {own}/{ESCROW}"));
    let administrator = PrivateKey::read(
        &std::fs::read_to_string(super::vaulted::ADMINISTRATOR_KEY).expect("the key"),
        &SecretBox::new(PASSPHRASE.into()),
    )
    .expect("the administrator's key opens");
    let key = sealing::opened(&escrow, &recorded, &administrator).expect("the escrow opens");

    // The journal so far put away, sealed as it is.
    as_root(
        port,
        &root,
        "echo atomos-sealed-line | systemd-cat -t atomos-claim && journalctl --sync && \
         journalctl --rotate",
    );
    let files: Vec<PathBuf> = as_root(port, &root, &format!("ls {own}/system@*.journal"))
        .lines()
        .map(PathBuf::from)
        .collect();
    let every: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
    let ran = |command: Vec<std::ffi::OsString>| {
        let words: Vec<String> = command
            .iter()
            .map(|word| format!("'{}'", word.to_string_lossy()))
            .collect();
        logged_in_as("root", port, &root, &words.join(" "))
    };
    let (passed, answered) = ran(sealing::verification_command(&key, &every));
    assert!(passed, "the sealed journal did not verify:\n{answered}");
    assert_eq!(sealing::verified(&answered, &every), Ok(()), "{answered}");
    for file in &every {
        let (shown, header) = ran(sealing::header_command(file));
        assert!(shown && sealing::sealed_continuously(&header), "{header}");
    }

    // The breaker the seal alone notices: an entry's time a microsecond off
    // in a copy of the first file put away -- read so by journalctl, and
    // failed at its tag.
    let changed = "/var/tmp/atomos-changed.journal";
    let now = as_root(
        port,
        &root,
        &format!(
            "cp '{}' {changed} && {}",
            every[0].display(),
            realtime_flipped(changed)
        ),
    );
    let now = now.trim();
    let exported = as_root(
        port,
        &root,
        &format!("journalctl --file={changed} --output=export | grep -a '^__REALTIME_TIMESTAMP='"),
    );
    assert!(
        exported
            .lines()
            .any(|line| line == format!("__REALTIME_TIMESTAMP={now}")),
        "journalctl does not read the changed time {now}:\n{exported}"
    );
    let (passed, answered) = ran(sealing::verification_command(&key, &[Path::new(changed)]));
    assert!(!passed, "a changed file verified:\n{answered}");
    assert!(
        answered.contains(TAG_FAILED),
        "not the seal that failed it:\n{answered}"
    );

    // And a key of another pair verifies none of the files left alone.
    let other = sealing::VerificationKey::read(&another_key(secrecy::ExposeSecret::expose_secret(
        key.written(),
    )))
    .expect("a key");
    let (passed, answered) = ran(sealing::verification_command(&other, &every));
    assert!(!passed, "a file verified with another key:\n{answered}");
    assert!(answered.contains(TAG_FAILED), "{answered}");
    drop(machine);
}
