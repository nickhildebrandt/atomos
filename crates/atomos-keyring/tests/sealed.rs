// SPDX-License-Identifier: Apache-2.0

//! The keyring's opener of the vault's seal on a software TPM (`swtpm`):
//! the vault's unlock key opened from the first ESP whose seal opens in
//! this start's moment, every ESP that lacks one named; and each state it
//! is left in without one -- the image's parts unfit, no seal, a TPM that
//! does not answer, a seal of another moment, a secret that is no unlock
//! key's length, a seal beside no master wrap that reads and opens -- said by its kind
//! (decision 0258 as amended 2026-12-23 and by devicekey, D-20261224-0120).
//! Needs `swtpm`, `tpm2-tools` and `openssl`.

use std::path::{Path, PathBuf};

use atomos_cryptography::tpm::{Device, Tpm};
use atomos_keyring::sealed::{Answered, Places, Unopened, Unwrapped, asked, opened, unhanded};
use atomos_testkit::tpm::{Emulator, PARENTS, PolicyKey as PolicyKeyFile};
use atomos_tpm::policy::{Moment, PolicyKey, policy_pcr};
use atomos_tpm::vault::{self, Lack};

/// The vault's unlock key the seal keeps: 32 bytes, as it is sealed.
const UNLOCK: [u8; atomos_vault::UNLOCK_KEY] = [0x5a; atomos_vault::UNLOCK_KEY];

/// The vault's master key wrapped under [`UNLOCK`], as the device's
/// installation puts it beside the seal (D-20261224-0120).
fn master() -> atomos_vault::MasterWrap {
    let vault = atomos_vault::Vault::create(
        &atomos_secret::SecretBox::new(Box::from("the image's")),
        atomos_cryptography::password::Cost::FLOOR,
    )
    .expect("a vault");
    vault
        .wrapped_for(&atomos_vault::UnlockKey::unsealed(&UNLOCK).expect("32 bytes"))
        .expect("wrapped")
}

/// `master` put beside the seal at `place`.
fn beside(place: &Path, master: &atomos_vault::MasterWrap) {
    let (at, _) = atomos_tpm::device::beside(place);
    std::fs::write(at, master.written()).expect("written");
}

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
    let wrapped = master();
    beside(&kept, &wrapped);
    let places = machine.places(&[lacking.clone(), kept.clone()]);
    let opened = opened(machine.device(), &places).expect("opened");
    assert_eq!(opened.unlock.expose_secret(), &UNLOCK);
    assert_eq!(opened.master, wrapped);
    assert_eq!(opened.from, kept);
    assert_eq!(opened.lacking, [(lacking, Lack::Absent)]);
}

/// Verifies: REQ-BOOT-124, REQ-VAULT-113. Technique: state transition --
/// the seal asked in the moment, then after the phase the barrier before
/// the pools measures. Oracle: the TPM's own answer (roadmap M4.60): it
/// opens the seal in the moment, and once PCR 11 holds the phase word
/// `atomos-pools` on top of the value the image signed, it refuses it to
/// whoever asks -- the keyring's own opening among them -- by its policy;
/// a seal of another Secure Boot state tells nothing of the moment. The
/// keyring handed nothing holds the seal to the moment without opening it
/// (REQ-VAULT-117): this image's and state's at either time, another
/// state's refused as such.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn the_seal_opens_in_the_moment_and_is_shut_once_the_pools_phase_is_measured() {
    let directory = atomos_testkit::shallow::directory("keyring-shut").expect("a directory");
    let machine = Machine::started(directory.path());
    let place = directory.path().join("esp/vault.tpm");
    machine.sealed(&UNLOCK, false, &place);
    beside(&place, &master());
    let places = machine.places(std::slice::from_ref(&place));
    // Held to the moment, never opened, by the keyring handed nothing.
    assert!(
        matches!(unhanded(machine.device(), &places), Unopened::Unhanded(ref at) if *at == [place.clone()]),
        "unhanded in the moment"
    );
    // In the moment: opened, and what it held dropped unread.
    assert!(
        matches!(asked(machine.device(), &places), Answered::Opened(ref at) if *at == place),
        "in the moment"
    );
    // The barrier's measurement, as systemd-pcrextend makes it: PCR 11
    // extended by the SHA-256 of the word.
    machine
        .tpm
        .extend(11, atomos_config::schema::vault::POOLS_PHASE.as_bytes());
    match asked(machine.device(), &places) {
        Answered::Shut(refused) => {
            assert_eq!(refused.len(), 1, "{refused:?}");
            assert_eq!(refused[0].0, place);
        }
        other => panic!("after the phase: {other:?}"),
    }
    assert!(matches!(
        opened(machine.device(), &places),
        Err(Unopened::Refused(_))
    ));
    assert!(matches!(
        unhanded(machine.device(), &places),
        Unopened::Unhanded(_)
    ));
    // Another Secure Boot state's seal: refused for its policy at every
    // moment of this one, so shut too, and said as the machine's measured
    // state to the keyring handed nothing.
    let other = directory.path().join("other/vault.tpm");
    machine.sealed(&UNLOCK, true, &other);
    assert!(
        unhanded(
            machine.device(),
            &Places {
                seals: vec![other.clone()],
                ..places.clone()
            }
        )
        .is_measured_state_changed()
    );
    assert!(matches!(
        asked(
            machine.device(),
            &Places {
                seals: vec![other],
                ..places.clone()
            }
        ),
        Answered::Shut(_)
    ));
    // No seal: nothing asked.
    assert!(matches!(
        asked(
            machine.device(),
            &Places {
                seals: vec![directory.path().join("none/vault.tpm")],
                ..places
            }
        ),
        Answered::Unasked(Unopened::NoSeal(_))
    ));
}

/// `wrap` as written with one bit of its wrapped key's byte `at` changed --
/// `at` told the wrapped key's length --, still base64 as a wrap writes it:
/// of the length a wrap is, and no longer what was sealed.
fn changed(wrap: &atomos_vault::MasterWrap, at: impl FnOnce(usize) -> usize) -> String {
    let written = wrap.written();
    let (first, field) = written
        .trim_end_matches('\n')
        .split_once('\n')
        .expect("its first line and its key");
    let padded = format!("{field}{}", "=".repeat((4 - field.len() % 4) % 4));
    let mut bytes = atomos_cryptography::base64::decode(&padded).expect("base64");
    let byte = at(bytes.len());
    bytes[byte] ^= 1;
    let field = atomos_cryptography::base64::encode(&bytes);
    format!("{first}\n{}\n", field.trim_end_matches('='))
}

/// Verifies: REQ-VAULT-284, REQ-VAULT-18, REQ-VAULT-19. Technique:
/// fault-injection -- a bit of the master wrap beside the first seal
/// changed since it was written: in its nonce, its wrapped key and its tag.
/// Oracle: specification (decision 0012: the master key wrapped with
/// AES-256-GCM-SIV, a fresh nonce before, the tag after). Of two ESPs, the
/// first's seal opens and its master wrap beside it reads and does not
/// open: the start takes the second, whole, rather than stop at the first;
/// with no whole one, the changed wrap is said as not opening, with its
/// place.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_master_wrap_that_reads_and_does_not_open_leaves_the_next_esp_to_the_start() {
    let directory =
        atomos_testkit::shallow::directory("keyring-changed-wrap").expect("a directory");
    let machine = Machine::started(directory.path());
    let (first, second) = (
        directory.path().join("esp0/vault.tpm"),
        directory.path().join("esp1/vault.tpm"),
    );
    let wrapped = master();
    for place in [&first, &second] {
        machine.sealed(&UNLOCK, false, place);
        beside(place, &wrapped);
    }
    let (first_master, _) = atomos_tpm::device::beside(&first);
    let changes = [
        ("its nonce", changed(&wrapped, |_| 0)),
        (
            "its key",
            changed(&wrapped, |_| atomos_cryptography::seal::NONCE),
        ),
        ("its tag", changed(&wrapped, |length| length - 1)),
    ];
    for (part, changed) in changes {
        assert_ne!(changed, wrapped.written(), "{part}");
        assert!(
            atomos_vault::MasterWrap::read(&changed).is_ok(),
            "{part}: it still reads"
        );
        std::fs::write(&first_master, &changed).expect("written");
        let taken = opened(
            machine.device(),
            &machine.places(&[first.clone(), second.clone()]),
        )
        .expect("opened from the second");
        assert_eq!(taken.from, second, "{part}");
        assert_eq!(taken.master, wrapped, "{part}");
        assert_eq!(taken.unlock.expose_secret(), &UNLOCK, "{part}");
        // The first alone: said as a wrap that does not open, with its place.
        match opened(
            machine.device(),
            &machine.places(std::slice::from_ref(&first)),
        ) {
            Err(Unopened::NoMasterWrap {
                place,
                why: Unwrapped::Unopened(atomos_vault::Error::DeviceMaster),
            }) => assert_eq!(place, first, "{part}"),
            other => panic!("{part}: a changed master wrap: {other:?}"),
        }
        assert_eq!(
            std::fs::read_to_string(&first_master).expect("read"),
            changed,
            "{part}: left as it is"
        );
    }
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

/// Verifies: REQ-VAULT-284. Technique: partition. Oracle: specification.
/// A seal that opens beside no master wrap that reads opens nothing: no
/// wrap, one damaged, one that is not text, and a directory in its place,
/// each said with its place and why.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_seal_beside_no_master_wrap_that_reads_opens_nothing() {
    let directory =
        atomos_testkit::shallow::directory("keyring-no-master-wrap").expect("a directory");
    let machine = Machine::started(directory.path());
    let place = directory.path().join("esp/vault.tpm");
    machine.sealed(&UNLOCK, false, &place);
    let places = machine.places(std::slice::from_ref(&place));
    match opened(machine.device(), &places) {
        Err(Unopened::NoMasterWrap { place: at, why }) => {
            assert_eq!(at, place);
            assert!(matches!(&why, Unwrapped::Unread(_)), "{why}");
            assert!(why.to_string().contains("os error 2"), "{why}");
        }
        other => panic!("no master wrap: {other:?}"),
    }
    let (master_at, _) = atomos_tpm::device::beside(&place);
    std::fs::write(&master_at, "atomos device vault master\n!\n").expect("written");
    match opened(machine.device(), &places) {
        Err(Unopened::NoMasterWrap { why, .. }) => {
            assert!(
                why.to_string().contains("no wrapped key in base64"),
                "{why}"
            );
        }
        other => panic!("a damaged master wrap: {other:?}"),
    }
    std::fs::write(&master_at, [0xff, 0xfe]).expect("written");
    assert!(matches!(
        opened(machine.device(), &places),
        Err(Unopened::NoMasterWrap {
            why: Unwrapped::NotText,
            ..
        })
    ));
    // A directory in its place is no file to read.
    std::fs::remove_file(&master_at).expect("removed");
    std::fs::create_dir(&master_at).expect("made");
    assert!(matches!(
        opened(machine.device(), &places),
        Err(Unopened::NoMasterWrap { why: Unwrapped::Unread(why), .. })
            if why.to_string() == "it is a directory, not a regular file"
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
