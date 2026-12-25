// SPDX-License-Identifier: Apache-2.0

//! The stand-in for atomos Setup on a software TPM (`swtpm`), through
//! `atomos-tpm`'s one way of installing a device's vault (D-20261224-0120):
//! the image's vault opened once with the key the test hands it; the
//! device's own key made; the vault's master key wrapped under it and the
//! key escrowed to the project's recovery key on every place it is named,
//! each whole; the key sealed last, under the moment of the next start, and
//! opened there; two installations of one image sharing no key; and a
//! power cut before the seal leaving nothing that opens. Needs `swtpm`,
//! `tpm2-tools` and `openssl`.

use std::path::{Path, PathBuf};

use atomos_cryptography::password::Cost;
use atomos_cryptography::tpm::{Device, Tpm};
use atomos_journal::Priority;
use atomos_secret::SecretBox;
use atomos_test_setup::{Failure, run};
use atomos_testkit::tpm::{Emulator, PARENTS, PolicyKey as PolicyKeyFile};
use atomos_tpm::policy::{Moment, PolicyKey, SignedPolicy, policy_pcr};
use atomos_vault::administrator::PrivateKey;
use atomos_vault::{Escrow, MasterWrap, UnlockKey, Vault};

/// What a run said: its lines to the journal.
type Said = Vec<(Priority, String)>;

/// `run` with `words` on `emulator`.
fn ran(emulator: &Emulator, words: &[&Path]) -> (Result<(), Failure>, Said) {
    let words: Vec<String> = words
        .iter()
        .map(|word| word.display().to_string())
        .collect();
    let mut said = Vec::new();
    let result = run(
        Device::Emulator {
            port: emulator.port(),
        },
        &words,
        &mut |priority, line| said.push((priority, line)),
    );
    (result, said)
}

/// The image's files, as a test hands them: its vault, the file holding its
/// unlock key, and the project's recovery key the image carries -- whose
/// private half the test keeps.
struct Image {
    /// The vault the image carries.
    vault: PathBuf,
    /// Its unlock key, as the credential.
    key: PathBuf,
    /// The recovery key's public half, as the image carries it.
    recovery: PathBuf,
    /// Its private half.
    holder: PrivateKey,
    /// Its PCR-policy key.
    policy: PolicyKeyFile,
}

impl Image {
    /// One image's files in `directory`.
    fn made(directory: &Path) -> Self {
        let mut vault =
            Vault::create(&SecretBox::new(Box::from("the image's")), Cost::FLOOR).expect("a vault");
        vault
            .put(
                "wlan_office",
                &SecretBox::new(Box::new(b"the wireless passphrase".to_vec())),
            )
            .expect("put");
        let at = |name: &str| directory.join(name);
        std::fs::write(at("vault"), vault.written().expect("written")).expect("written");
        std::fs::write(at("atomos.test.setup"), vault.unlock_key().expose_secret())
            .expect("written");
        let holder = PrivateKey::generate().expect("a key");
        std::fs::write(
            at("recovery"),
            format!(
                "# The project's recovery key.\n{}\n",
                holder.public().expect("public")
            ),
        )
        .expect("written");
        Self {
            vault: at("vault"),
            key: at("atomos.test.setup"),
            recovery: at("recovery"),
            holder,
            policy: PolicyKeyFile::made(directory, "image"),
        }
    }

    /// Its words, `places` after them.
    fn words<'a>(&'a self, places: &'a [PathBuf]) -> Vec<&'a Path> {
        let mut words = vec![
            self.key.as_path(),
            self.vault.as_path(),
            self.recovery.as_path(),
            self.policy.public(),
        ];
        words.extend(places.iter().map(PathBuf::as_path));
        words
    }
}

/// A machine's TPM in its moment, in a directory of its own.
fn machine(directory: &Path) -> Emulator {
    std::fs::create_dir_all(directory).expect("a directory");
    let tpm = Emulator::started(directory);
    tpm.with_parent(PARENTS[0], directory);
    tpm.extend(7, b"secure boot, the project's db");
    tpm.extend(11, b"the image");
    tpm
}

/// The seal at `place` opened by `tpm` in this start, as the keyring opens
/// it: the device's key.
fn opened(tpm: &Emulator, image: &Image, place: &Path, directory: &Path) -> UnlockKey {
    let key = PolicyKey::read(&std::fs::read(image.policy.public()).expect("read")).expect("a key");
    let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("a parent");
    let moment = Moment::of(&mut opened, key).expect("the moment");
    let now = opened.pcrs(&[11]).expect("read")[0];
    let signature = image.policy.signed(
        &policy_pcr(&[0u8; 32], &[11], &[now]),
        &moment.key().fingerprint(),
        directory,
    );
    let signed = SignedPolicy::read(&signature, moment.key(), Some(&now)).expect("signed");
    let sealed =
        atomos_tpm::vault::Sealed::read(&std::fs::read(place).expect("a seal")).expect("a seal");
    let secret =
        atomos_tpm::vault::open(&mut opened, &parent, &sealed, &moment, &signed).expect("opened");
    UnlockKey::unsealed(secret.expose_secret()).expect("a key")
}

/// The master wrap and the escrow beside the seal at `place`.
fn beside(place: &Path) -> (MasterWrap, Escrow) {
    let (master, escrow) = atomos_tpm::device::beside(place);
    (
        MasterWrap::read(&std::fs::read_to_string(master).expect("a master wrap")).expect("read"),
        Escrow::read(&std::fs::read_to_string(escrow).expect("an escrow")).expect("read"),
    )
}

/// The fingerprint a run said of the device's key it made.
fn made(said: &Said) -> String {
    said.iter()
        .find_map(|(_, line)| line.strip_prefix(atomos_test_world::DEVICE_KEY_MADE))
        .unwrap_or_else(|| panic!("no key was made: {said:?}"))
        .to_owned()
}

/// Verifies: REQ-VAULT-286. Technique: state transition. Oracle:
/// specification. Installed on each place, a place it cannot write said at
/// the warning level, the key's line and the sealed line said once it
/// holds; the seal opens in the start it was made for to the device's key,
/// which opens the master wrap beside it, opens the image's vault there
/// and is the key the escrow gives the recovery key's holder.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn the_device_s_key_is_made_kept_beside_each_seal_and_opens_there() {
    let directory = atomos_testkit::shallow::directory("test-setup-sealed").expect("a directory");
    let image = Image::made(directory.path());
    let tpm = machine(&directory.path().join("machine"));
    let blocked = directory.path().join("a file");
    std::fs::write(&blocked, "where a directory goes").expect("written");
    let places = [
        directory.path().join("esp0/EFI/atomos/vault/vault.tpm"),
        blocked.join("vault.tpm"),
        directory.path().join("esp1/EFI/atomos/vault/vault.tpm"),
    ];
    let (result, said) = ran(&tpm, &image.words(&places));
    result.expect("installed");
    let lines: Vec<&str> = said.iter().map(|(_, line)| line.as_str()).collect();
    assert_eq!(said.len(), 5, "{said:?}");
    assert_eq!(said[0].0, Priority::Warning);
    assert!(
        lines[0].starts_with(&format!(
            "the vault's seal could not be written on {}: ",
            places[1].display()
        )),
        "{said:?}"
    );
    for (line, place) in lines[1..3].iter().zip([&places[0], &places[2]]) {
        assert_eq!(
            *line,
            format!("the vault's seal is written on {}", place.display())
        );
    }
    assert_eq!(lines[4], atomos_test_world::SETUP_SEALED);
    let fingerprint = made(&said);
    // The blocked place keeps nothing; the others the same seal, master
    // wrap and escrow.
    assert!(!places[1].exists());
    assert_eq!(
        std::fs::read(&places[0]).expect("a seal"),
        std::fs::read(&places[2]).expect("a seal")
    );
    let key = opened(&tpm, &image, &places[0], directory.path());
    assert_eq!(key.fingerprint().expect("derived"), fingerprint);
    let (master, escrow) = beside(&places[0]);
    assert_eq!(escrow.device(), fingerprint);
    let recovered = escrow
        .opened(&image.holder)
        .expect("the recovery key opens it");
    assert_eq!(recovered.expose_secret(), key.expose_secret());
    let carried = std::fs::read_to_string(&image.vault).expect("read");
    let on_device = Vault::open_on_device(&carried, &master, key).expect("it opens");
    assert_eq!(
        on_device
            .get("wlan_office")
            .expect("held")
            .expose_secret()
            .as_slice(),
        b"the wireless passphrase"
    );
    // The image's own key opens no part the device keeps.
    let image_key = UnlockKey::unsealed(&std::fs::read(&image.key).expect("read")).expect("32");
    assert!(matches!(
        Vault::open_on_device(&carried, &master, image_key),
        Err(atomos_vault::Error::DeviceMaster)
    ));
}

/// Verifies: REQ-VAULT-283. Technique: pairwise (two installations of
/// one image). Oracle: relation. Each machine's key, its fingerprint, its
/// pool's key and early key are its own; neither key opens the other's
/// master wrap. The breaker, run here: the second's wrap made anew under
/// the first's key -- one key for both -- gives the first's pool and early
/// keys and opens with the first's key, each of which the checks refuse.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn two_installations_of_one_image_share_no_key() {
    let directory = atomos_testkit::shallow::directory("test-setup-two").expect("a directory");
    let image = Image::made(directory.path());
    let carried = std::fs::read_to_string(&image.vault).expect("read");
    let mut installed = Vec::new();
    for name in ["first", "second"] {
        let tpm = machine(&directory.path().join(name));
        let place = directory
            .path()
            .join(name)
            .join("esp/EFI/atomos/vault/vault.tpm");
        let (result, said) = ran(&tpm, &image.words(std::slice::from_ref(&place)));
        result.expect("installed");
        let key = opened(&tpm, &image, &place, directory.path());
        assert_eq!(key.fingerprint().expect("derived"), made(&said));
        installed.push((key, beside(&place).0));
    }
    let [(first, first_master), (second, second_master)] =
        <[_; 2]>::try_from(installed).unwrap_or_else(|_| panic!("two installations"));
    assert_ne!(first.expose_secret(), second.expose_secret());
    assert_ne!(
        first.fingerprint().expect("derived"),
        second.fingerprint().expect("derived")
    );
    let copy = |key: &UnlockKey| UnlockKey::unsealed(key.expose_secret()).expect("32");
    let pool = |master: &MasterWrap, key: &UnlockKey| {
        let vault = Vault::open_on_device(&carried, master, copy(key)).expect("it opens");
        (
            *vault.pool_key("data").expect("a key").expose_secret(),
            *vault.early_key().expect("derived").expose_secret(),
        )
    };
    let (first_pool, first_early) = pool(&first_master, &first);
    let (second_pool, second_early) = pool(&second_master, &second);
    assert_ne!(first_pool, second_pool);
    assert_ne!(first_early, second_early);
    for (master, key) in [(&first_master, &second), (&second_master, &first)] {
        assert!(matches!(
            Vault::open_on_device(&carried, master, copy(key)),
            Err(atomos_vault::Error::DeviceMaster)
        ));
    }
    // The breaker: both given one key.
    let shared = Vault::open_on_device(&carried, &first_master, copy(&first))
        .expect("it opens")
        .wrapped_for(&first)
        .expect("wrapped");
    assert_eq!(pool(&shared, &first), (first_pool, first_early));
    assert!(Vault::open_on_device(&carried, &shared, copy(&first)).is_ok());
}

/// Verifies: REQ-VAULT-286. Technique: fault injection (a power cut).
/// Oracle: specification. On a machine of two ESPs, an installation cut
/// after the escrow and the master wrap are on both and before the seal
/// leaves no seal, so nothing opens; Setup run again makes another key,
/// seals it on both, and no file of the cut installation's key is left:
/// its key, recovered from its escrow, opens nothing there. Cut again over
/// that whole installation, no seal of it is left on either ESP, and Setup
/// again installs whole.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_power_cut_before_the_seal_leaves_nothing_that_opens_and_setup_again_installs_whole() {
    let directory = atomos_testkit::shallow::directory("test-setup-cut").expect("a directory");
    let image = Image::made(directory.path());
    let tpm = machine(&directory.path().join("machine"));
    let places = [
        directory.path().join("esp0/EFI/atomos/vault/vault.tpm"),
        directory.path().join("esp1/EFI/atomos/vault/vault.tpm"),
    ];
    let carried = std::fs::read_to_string(&image.vault).expect("read");
    let image_key = || UnlockKey::unsealed(&std::fs::read(&image.key).expect("read")).expect("32");
    let recipients = [image.holder.public().expect("public")];
    // A cut: begun on both ESPs, never sealed -- its key's fingerprint.
    let cut_short = || {
        let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
        let parent = atomos_tpm::parent::take(&mut opened).expect("a parent");
        let begun = atomos_tpm::device::begin(
            &mut opened,
            &parent,
            (&carried, image_key()),
            &recipients,
            &places,
        )
        .expect("begun");
        begun
            .vault()
            .unlock_key()
            .fingerprint()
            .expect("a fingerprint")
    };
    let cut = cut_short();
    for place in &places {
        assert!(!place.exists(), "a seal at {}", place.display());
        assert_eq!(beside(place).1.device(), cut);
    }
    // What the cut installation's key was, from its escrow.
    let cut_key = beside(&places[0])
        .1
        .opened(&image.holder)
        .expect("it opens");
    // Setup again, whole.
    let (result, said) = ran(&tpm, &image.words(&places));
    result.expect("installed");
    let fingerprint = made(&said);
    assert_ne!(fingerprint, cut);
    for place in &places {
        let key = opened(&tpm, &image, place, directory.path());
        assert_eq!(key.fingerprint().expect("derived"), fingerprint);
        let (master, escrow) = beside(place);
        assert_eq!(escrow.device(), fingerprint);
        assert!(matches!(
            Vault::open_on_device(
                &carried,
                &master,
                UnlockKey::unsealed(cut_key.expose_secret()).expect("32")
            ),
            Err(atomos_vault::Error::DeviceMaster)
        ));
    }
    // Cut again, over the whole installation: every seal of it is taken
    // away from both ESPs before anything of the new key is written, so
    // no seal is left beside the files of another key, and Setup again
    // installs whole.
    let again = cut_short();
    assert_ne!(again, fingerprint);
    for place in &places {
        assert!(!place.exists(), "a seal at {}", place.display());
        assert_eq!(beside(place).1.device(), again);
    }
    let (result, said) = ran(&tpm, &image.words(&places));
    result.expect("installed");
    let last = made(&said);
    for place in &places {
        let key = opened(&tpm, &image, place, directory.path());
        assert_eq!(key.fingerprint().expect("derived"), last);
        assert_eq!(beside(place).1.device(), last);
    }
}

/// Verifies: REQ-VAULT-286. Technique: fault injection (a file system that
/// takes the master wraps and escrows, then no seal). Oracle:
/// specification. An installation begun whole on two ESPs whose seals
/// cannot then be written is refused as sealed nowhere, not said
/// installed, and no seal is left for a start to open; what is begun is
/// said by its places and whether it escrowed, and never by its key.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_seal_written_on_no_place_is_no_installation() {
    let directory = atomos_testkit::shallow::directory("test-setup-unsealed").expect("a directory");
    let image = Image::made(directory.path());
    let tpm = machine(&directory.path().join("machine"));
    let places = [
        directory.path().join("esp0/vault.tpm"),
        directory.path().join("esp1/vault.tpm"),
    ];
    let carried = std::fs::read_to_string(&image.vault).expect("read");
    let image_key = UnlockKey::unsealed(&std::fs::read(&image.key).expect("read")).expect("32");
    let key = PolicyKey::read(&std::fs::read(image.policy.public()).expect("read")).expect("a key");
    let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("a parent");
    let secure_boot = opened.pcrs(&[7]).expect("PCR 7")[0];
    let moment = Moment::new(key, secure_boot);
    let begun = atomos_tpm::device::begin(
        &mut opened,
        &parent,
        (&carried, image_key),
        &[image.holder.public().expect("public")],
        &places,
    )
    .expect("begun");
    assert_eq!(
        format!("{begun:?}"),
        format!(
            "Begun {{ whole: [{:?}, {:?}], lacking: [], escrowed: true, .. }}",
            places[0], places[1]
        )
    );
    // A directory in each seal's place: no seal is written over it.
    for place in &places {
        std::fs::create_dir_all(place).expect("a directory");
    }
    let refused = begun.seal(&mut opened, &parent, &moment);
    assert!(
        matches!(refused, Err(atomos_tpm::device::Failure::SealedNowhere(2))),
        "{refused:?}"
    );
    assert_eq!(
        atomos_tpm::device::Failure::SealedNowhere(2).to_string(),
        "the device's key was sealed on none of the 2 ESPs it was to be: the installation is not \
         whole"
    );
    // No seal is left for a start to open: each place lacks one.
    let found = atomos_tpm::vault::found(&places);
    assert_eq!(
        found
            .lacking
            .iter()
            .map(|(place, _)| place)
            .collect::<Vec<_>>(),
        places.iter().collect::<Vec<_>>()
    );
}

/// Verifies: REQ-VAULT-285. Technique: partition. Oracle: specification.
/// An image that carries no recovery key: installed all the same, its key
/// escrowed nowhere and said so at the warning level once the installation
/// says it escrowed it nowhere, no escrow beside the seal -- one an
/// installation before left there taken away.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn without_a_recovery_key_the_key_is_escrowed_nowhere_and_that_is_said() {
    let directory =
        atomos_testkit::shallow::directory("test-setup-unescrowed").expect("a directory");
    let image = Image::made(directory.path());
    let tpm = machine(&directory.path().join("machine"));
    let place = directory.path().join("esp/EFI/atomos/vault/vault.tpm");
    let (_, escrow_at) = atomos_tpm::device::beside(&place);
    std::fs::create_dir_all(escrow_at.parent().expect("a directory")).expect("made");
    std::fs::write(&escrow_at, "an installation before's").expect("written");
    std::fs::remove_file(&image.recovery).expect("removed");
    let (result, said) = ran(&tpm, &image.words(std::slice::from_ref(&place)));
    result.expect("installed");
    // Said once the installation is done, from what it says it did: after
    // the seal is written, before the key's line.
    let lines: Vec<&str> = said.iter().map(|(_, line)| line.as_str()).collect();
    assert_eq!(said.len(), 4, "{said:?}");
    assert_eq!(
        lines[0],
        format!("the vault's seal is written on {}", place.display())
    );
    assert_eq!(said[1].0, Priority::Warning);
    assert_eq!(
        lines[1],
        format!(
            "the image carries no recovery key at {}: the device's key is escrowed nowhere, \
             and is lost with its TPM",
            image.recovery.display()
        )
    );
    assert!(lines[2].starts_with(atomos_test_world::DEVICE_KEY_MADE));
    assert!(place.exists());
    assert!(!escrow_at.exists());
}

/// Verifies: REQ-VAULT-286. Technique: partition. Oracle: specification.
/// What keeps it from installing anything -- its words, its files, the
/// image's key, a vault that is no text, a recovery key that is none, the
/// policy key, a seal before that stays, places none of which it can
/// write, a TPM that does not answer -- is refused by its kind, nothing
/// said as sealed.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn what_keeps_it_from_installing_is_refused_by_its_kind() {
    let directory = atomos_testkit::shallow::directory("test-setup-refused").expect("a directory");
    let image = Image::made(directory.path());
    let tpm = machine(&directory.path().join("machine"));
    let place = [directory.path().join("esp/vault.tpm")];
    let absent = directory.path().join("absent");
    assert!(matches!(ran(&tpm, &[]).0, Err(Failure::Words(0))));
    assert!(matches!(
        ran(&tpm, &image.words(&[])).0,
        Err(Failure::Words(4))
    ));
    let mut words = image.words(&place);
    words[0] = &absent;
    assert!(matches!(
        ran(&tpm, &words).0,
        Err(Failure::Unread { path, .. }) if path == absent
    ));
    let short = directory.path().join("short");
    std::fs::write(&short, [7; 31]).expect("written");
    let mut words = image.words(&place);
    words[0] = &short;
    assert!(matches!(ran(&tpm, &words).0, Err(Failure::ImageKey(31))));
    let binary = directory.path().join("binary");
    std::fs::write(&binary, [0xff, 0xfe]).expect("written");
    let mut words = image.words(&place);
    words[1] = &binary;
    assert!(matches!(ran(&tpm, &words).0, Err(Failure::Vault)));
    let mut words = image.words(&place);
    words[2] = &image.vault;
    assert!(matches!(
        ran(&tpm, &words).0,
        Err(Failure::Recovery(path)) if path == image.vault
    ));
    let mut words = image.words(&place);
    words[2] = &binary;
    assert!(matches!(ran(&tpm, &words).0, Err(Failure::Recovery(_))));
    let mut words = image.words(&place);
    words[3] = &image.vault;
    assert!(matches!(
        ran(&tpm, &words).0,
        Err(Failure::Tpm(atomos_tpm::Error::PolicyKey(_)))
    ));
    // Another image's key opens not the vault the image carries.
    let other = directory.path().join("other");
    std::fs::write(&other, [7; 32]).expect("written");
    let mut words = image.words(&place);
    words[0] = &other;
    assert!(matches!(
        ran(&tpm, &words).0,
        Err(Failure::Device(atomos_tpm::device::Failure::Vault(
            atomos_vault::Error::Unlock
        )))
    ));
    // A seal before that cannot be taken away -- a name longer than the
    // file system takes, here -- refuses the whole, before anything of the
    // new key is written on the place before it.
    let first = directory.path().join("esp0/vault.tpm");
    let unremoved = directory.path().join("x".repeat(300)).join("vault.tpm");
    let refused = ran(&tpm, &image.words(&[first.clone(), unremoved.clone()])).0;
    assert!(
        matches!(
            &refused,
            Err(Failure::Device(atomos_tpm::device::Failure::Unremoved { place, .. }))
                if *place == unremoved
        ),
        "{refused:?}"
    );
    assert!(!atomos_tpm::device::beside(&first).0.exists());
    let blocked = directory.path().join("a file");
    std::fs::write(&blocked, "where a directory goes").expect("written");
    let (result, said) = ran(&tpm, &image.words(&[blocked.join("vault.tpm")]));
    assert!(
        matches!(
            result,
            Err(Failure::Device(atomos_tpm::device::Failure::Nowhere(1)))
        ),
        "{result:?}"
    );
    assert!(
        said.iter()
            .all(|(_, line)| line != atomos_test_world::SETUP_SEALED),
        "{said:?}"
    );
    // A TPM that does not answer.
    let state = tpm.lost_power();
    let silent = Emulator::on(state);
    let port = silent.port();
    drop(silent);
    let words: Vec<String> = image
        .words(&place)
        .iter()
        .map(|word| word.display().to_string())
        .collect();
    let refused = run(Device::Emulator { port }, &words, &mut |_, _| {});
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
