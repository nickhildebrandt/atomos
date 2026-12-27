// SPDX-License-Identifier: Apache-2.0

//! The keyring's opener of the vault's seal on a software TPM (`swtpm`):
//! the vault's unlock key opened from the first ESP whose seal opens in
//! this start's moment, every ESP that lacks one named; and each state it
//! is left in without one -- the image's parts unfit, no seal, a TPM that
//! does not answer, a seal of another moment, a secret that is no unlock
//! key's length -- said by its kind (decision 0258 as amended 2026-12-23). Needs
//! `swtpm`, `tpm2-tools` and `openssl`.

use std::path::{Path, PathBuf};

use atomos_cryptography::tpm::{Device, Tpm};
use atomos_keyring::sealed::{Places, Unopened, opened};
use atomos_testkit::tpm::{Emulator, PARENTS, PolicyKey as PolicyKeyFile};
use atomos_tpm::policy::{Moment, PolicyKey, policy_pcr};
use atomos_tpm::vault::{self, Lack};

/// The vault's unlock key the seal keeps: 32 bytes, as it is sealed.
const UNLOCK: [u8; atomos_vault::UNLOCK_KEY] = [0x5a; atomos_vault::UNLOCK_KEY];

/// A machine in its moment: its TPM, its image's key and its files.
struct Machine {
    directory: PathBuf,
    tpm: Emulator,
    image: PolicyKeyFile,
}

impl Machine {
    /// Started under the project's db, its image measured into PCR 11,
    /// nothing in PCR 12.
    fn started(directory: &Path) -> Self {
        let tpm = Emulator::started(directory);
        tpm.with_parent(PARENTS[0], directory);
        tpm.extend(7, b"secure boot, the project's db");
        tpm.extend(11, b"the image");
        Self {
            directory: directory.to_path_buf(),
            tpm,
            image: PolicyKeyFile::made(directory, "image"),
        }
    }

    /// The TPM, opened as a program opens it.
    fn device(&self) -> Device {
        Device::Emulator {
            port: self.tpm.port(),
        }
    }

    /// `secret` sealed under this start's moment -- or one of another
    /// PCR 7, where `other` -- on `place`.
    fn sealed(&self, secret: &[u8], other: bool, place: &Path) {
        let key =
            PolicyKey::read(&std::fs::read(self.image.public()).expect("read")).expect("a key");
        let mut tpm = Tpm::open(self.device()).expect("the TPM");
        let parent = atomos_tpm::parent::take(&mut tpm).expect("a parent");
        let mut moment = Moment::of(&mut tpm, key).expect("the moment");
        if other {
            moment = Moment::new(moment.key().clone(), [7; 32]);
        }
        let written = vault::seal(&mut tpm, &parent, &moment, secret, &[place.to_path_buf()])
            .expect("sealed");
        assert!(written.places[0].1.is_ok(), "{:?}", written.places);
    }

    /// The image's parts as `atomos-init` hands them to systemd -- its key,
    /// its signature of PCR 11 as it is now -- and `seals`.
    fn places(&self, seals: &[PathBuf]) -> Places {
        let now = Tpm::open(self.device())
            .expect("the TPM")
            .pcrs(&[11])
            .expect("read")[0];
        let key =
            PolicyKey::read(&std::fs::read(self.image.public()).expect("read")).expect("a key");
        let signature = self.directory.join("tpm2-pcr-signature.json");
        std::fs::write(
            &signature,
            self.image.signed(
                &policy_pcr(&[0u8; 32], &[11], &[now]),
                &key.fingerprint(),
                &self.directory,
            ),
        )
        .expect("written");
        Places {
            key: self.image.public().to_path_buf(),
            signature,
            seals: seals.to_vec(),
        }
    }
}

/// Verifies: REQ-TPM-18. Technique: state transition. Oracle:
/// specification. The unlock key is opened from the first ESP whose seal
/// opens, an ESP without one named, by the keyring alone.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn the_unlock_key_opens_from_the_first_esp_that_keeps_its_seal_and_a_lacking_one_is_named() {
    let directory = atomos_testkit::shallow::directory("keyring-sealed").expect("a directory");
    let machine = Machine::started(directory.path());
    let (lacking, kept) = (
        directory.path().join("esp1/vault.tpm"),
        directory.path().join("esp0/vault.tpm"),
    );
    machine.sealed(&UNLOCK, false, &kept);
    let places = machine.places(&[lacking.clone(), kept.clone()]);
    let opened = opened(machine.device(), &places).expect("opened");
    assert_eq!(opened.unlock.expose_secret(), &UNLOCK);
    assert_eq!(opened.from, kept);
    assert_eq!(opened.lacking, [(lacking, Lack::Absent)]);
}

/// Verifies: REQ-TPM-18. Technique: partition. Oracle: specification.
/// Each state without an unlock key is said by its kind: the image's key
/// and signature missing or unfit, no seal anywhere, a TPM that does not
/// answer, a seal of another PCR 7, and a secret that is no unlock key's
/// length -- a passphrase, as the vault's seal held before its amendment.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn each_state_without_an_unlock_key_is_said_by_its_kind() {
    let directory = atomos_testkit::shallow::directory("keyring-unopened").expect("a directory");
    let machine = Machine::started(directory.path());
    let place = directory.path().join("esp/vault.tpm");
    machine.sealed(&UNLOCK, false, &place);
    let places = machine.places(std::slice::from_ref(&place));
    let garbage = directory.path().join("garbage");
    std::fs::write(&garbage, "no key and no signature").expect("written");
    let unfit = |what: &str, changed: Places| match opened(machine.device(), &changed) {
        Err(Unopened::Image {
            what: named, path, ..
        }) => assert_eq!((named, path), (what, changed_path(&changed, what))),
        other => panic!("{what}: {other:?}"),
    };
    let missing = directory.path().join("missing");
    unfit(
        "PCR public key",
        Places {
            key: missing.clone(),
            ..places.clone()
        },
    );
    unfit(
        "PCR public key",
        Places {
            key: garbage.clone(),
            ..places.clone()
        },
    );
    unfit(
        "PCR signature",
        Places {
            signature: missing.clone(),
            ..places.clone()
        },
    );
    unfit(
        "PCR signature",
        Places {
            signature: garbage,
            ..places.clone()
        },
    );
    // No seal anywhere: the TPM is not asked.
    assert!(matches!(
        opened(
            Device::Emulator { port: 1 },
            &Places {
                seals: vec![missing.clone()],
                ..places.clone()
            }
        ),
        Err(Unopened::NoSeal(lacking)) if lacking == [(missing, Lack::Absent)]
    ));
    // A TPM that does not answer.
    assert!(matches!(
        opened(Device::Emulator { port: 1 }, &places),
        Err(Unopened::Tpm(_))
    ));
    // A seal of another Secure Boot state: refused, not opened, and told
    // apart as the machine's measured state (Q-499).
    let other = directory.path().join("other/vault.tpm");
    machine.sealed(&UNLOCK, true, &other);
    match opened(
        machine.device(),
        &Places {
            seals: vec![other.clone()],
            ..places.clone()
        },
    ) {
        Err(Unopened::Refused(refused)) => {
            assert_eq!(refused.len(), 1, "{refused:?}");
            assert_eq!(refused[0].0, other);
            assert!(
                matches!(
                    refused[0].1,
                    atomos_tpm::Error::AnotherSecureBootState { .. }
                ),
                "{refused:?}"
            );
        }
        other => panic!("another PCR 7: {other:?}"),
    }
    // A secret that is no unlock key's length.
    let bytes = directory.path().join("bytes/vault.tpm");
    machine.sealed(b"a passphrase, sealed", false, &bytes);
    assert!(matches!(
        opened(
            machine.device(),
            &Places {
                seals: vec![bytes],
                ..places
            }
        ),
        Err(Unopened::NotAKey(20))
    ));
}

/// The path of `places` the part `what` is read from.
fn changed_path(places: &Places, what: &str) -> String {
    if what == "PCR public key" {
        places.key.display().to_string()
    } else {
        places.signature.display().to_string()
    }
}
