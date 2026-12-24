// SPDX-License-Identifier: Apache-2.0

//! The stand-in for atomos Setup on a software TPM (`swtpm`): the secret
//! sealed once under the moment of the next start and written on every
//! place it is named, each whole, a place it cannot write said; the seal
//! opens in that start; and what keeps it from sealing anything is said
//! (decision 0258 as amended 2026-12-23). Needs `swtpm`, `tpm2-tools` and
//! `openssl`.

use std::path::{Path, PathBuf};

use atomos_cryptography::tpm::{Device, Tpm};
use atomos_journal::Priority;
use atomos_test_setup::{Failure, run};
use atomos_testkit::tpm::{Emulator, PARENTS, PolicyKey as PolicyKeyFile};
use atomos_tpm::policy::{Moment, PolicyKey, SignedPolicy, policy_pcr};

/// The secret the test hands it.
const SECRET: &[u8] = b"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

/// What a run said: its lines to the journal and what it wrote out.
struct Said {
    lines: Vec<(Priority, String)>,
    out: Vec<u8>,
}

/// `run` with `words` on `emulator`.
fn ran(emulator: &Emulator, words: &[&Path]) -> (Result<(), Failure>, Said) {
    let words: Vec<String> = words
        .iter()
        .map(|word| word.display().to_string())
        .collect();
    let mut said = Said {
        lines: Vec::new(),
        out: Vec::new(),
    };
    let mut lines = Vec::new();
    let result = run(
        Device::Emulator {
            port: emulator.port(),
        },
        &words,
        &mut said.out,
        &mut |priority, line| lines.push((priority, line)),
    );
    said.lines = lines;
    (result, said)
}

/// A machine's TPM in its moment, its image's key, and its files.
fn machine(directory: &Path) -> (Emulator, PolicyKeyFile, PathBuf) {
    let tpm = Emulator::started(directory);
    tpm.with_parent(PARENTS[0], directory);
    tpm.extend(7, b"secure boot, the project's db");
    tpm.extend(11, b"the image");
    let image = PolicyKeyFile::made(directory, "image");
    let secret = directory.join("atomos.test.setup");
    std::fs::write(&secret, SECRET).expect("written");
    (tpm, image, secret)
}

/// Verifies: REQ-TPM-19. Technique: state transition. Oracle:
/// specification. Sealed for the next start on each place, a place it
/// cannot write said at the warning level, its line said once it holds,
/// and opened in that start.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn the_secret_is_sealed_for_the_next_start_on_each_place_and_opens_there() {
    let directory = atomos_testkit::shallow::directory("test-setup-sealed").expect("a directory");
    let (tpm, image, secret) = machine(directory.path());
    let blocked = directory.path().join("a file");
    std::fs::write(&blocked, "where a directory goes").expect("written");
    let places = [
        directory.path().join("esp0/EFI/atomos/vault/vault.tpm"),
        blocked.join("vault.tpm"),
        directory.path().join("esp1/EFI/atomos/vault/vault.tpm"),
    ];
    let (result, said) = ran(
        &tpm,
        &[&secret, image.public(), &places[0], &places[1], &places[2]],
    );
    result.expect("sealed");
    assert_eq!(
        String::from_utf8_lossy(&said.out),
        format!("{}\n", atomos_test_world::SETUP_SEALED)
    );
    assert_eq!(said.lines.len(), 3, "{:?}", said.lines);
    assert_eq!(
        said.lines[0],
        (
            Priority::Info,
            format!("the vault's seal is written on {}", places[0].display())
        )
    );
    assert_eq!(said.lines[1].0, Priority::Warning);
    assert!(
        said.lines[1].1.starts_with(&format!(
            "the vault's seal could not be written on {}: ",
            places[1].display()
        )),
        "{:?}",
        said.lines[1]
    );
    assert_eq!(
        said.lines[2],
        (
            Priority::Info,
            format!("the vault's seal is written on {}", places[2].display())
        )
    );
    let written = std::fs::read(&places[0]).expect("written");
    assert_eq!(std::fs::read(&places[2]).expect("written"), written);
    // Opened in the start it was sealed for: this one's PCRs, PCR 12 at
    // noughts.
    let key = PolicyKey::read(&std::fs::read(image.public()).expect("read")).expect("a key");
    let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("a parent");
    let moment = Moment::of(&mut opened, key).expect("the moment");
    let now = opened.pcrs(&[11]).expect("read")[0];
    let signature = image.signed(
        &policy_pcr(&[0u8; 32], &[11], &[now]),
        &moment.key().fingerprint(),
        directory.path(),
    );
    let signed = SignedPolicy::read(&signature, moment.key(), Some(&now)).expect("signed");
    let sealed = atomos_tpm::vault::Sealed::read(&written).expect("a seal");
    let secret =
        atomos_tpm::vault::open(&mut opened, &parent, &sealed, &moment, &signed).expect("opened");
    assert_eq!(secret.expose_secret(), SECRET);
}

/// Verifies: REQ-TPM-19. Technique: partition. Oracle: specification.
/// What keeps it from sealing anything -- its words, its files, the
/// secret's size, the TPM, and places none of which it can write -- is
/// refused by its kind, nothing said as written.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn what_keeps_it_from_sealing_is_refused_by_its_kind() {
    let directory = atomos_testkit::shallow::directory("test-setup-refused").expect("a directory");
    let (tpm, image, secret) = machine(directory.path());
    let place = directory.path().join("esp/vault.tpm");
    let absent = directory.path().join("absent");
    assert!(matches!(ran(&tpm, &[]).0, Err(Failure::Words(0))));
    assert!(matches!(
        ran(&tpm, &[&secret, image.public()]).0,
        Err(Failure::Words(2))
    ));
    assert!(matches!(
        ran(&tpm, &[&absent, image.public(), &place]).0,
        Err(Failure::Unread { path, .. }) if path == absent
    ));
    let empty = directory.path().join("empty");
    std::fs::write(&empty, "").expect("written");
    let large = directory.path().join("large");
    std::fs::write(&large, [b'a'; 129]).expect("written");
    for (file, length) in [(&empty, 0), (&large, 129)] {
        assert!(matches!(
            ran(&tpm, &[file, image.public(), &place]).0,
            Err(Failure::Secret(said)) if said == length
        ));
    }
    assert!(matches!(
        ran(&tpm, &[&secret, &secret, &place]).0,
        Err(Failure::Tpm(atomos_tpm::Error::PolicyKey(_)))
    ));
    let blocked = directory.path().join("a file");
    std::fs::write(&blocked, "where a directory goes").expect("written");
    let (result, said) = ran(&tpm, &[&secret, image.public(), &blocked.join("vault.tpm")]);
    assert!(matches!(result, Err(Failure::Nowhere(1))), "{result:?}");
    assert_eq!(String::from_utf8_lossy(&said.out), "");
    assert_eq!(
        result.map_err(|failure| failure.to_string()),
        Err("the seal was written on none of the 1 places it was named".to_owned())
    );
    // A TPM that does not answer.
    let state = tpm.lost_power();
    let silent = Emulator::on(state);
    let port = silent.port();
    drop(silent);
    let mut lines = Vec::new();
    let refused = run(
        Device::Emulator { port },
        &[
            secret.display().to_string(),
            image.public().display().to_string(),
            place.display().to_string(),
        ],
        &mut Vec::new(),
        &mut |priority, line| lines.push((priority, line)),
    );
    assert!(
        matches!(
            refused,
            Err(Failure::Tpm(atomos_tpm::Error::Tpm(
                atomos_cryptography::tpm::Error::Unreached { .. }
            )))
        ),
        "{refused:?}"
    );
}
