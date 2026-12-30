// SPDX-License-Identifier: Apache-2.0

//! The stand-in for atomos Setup on a software TPM (`swtpm`), through
//! `atomos-tpm`'s one way of installing a device's vault (D-20261224-0120):
//! the image's vault opened once with the key the test hands it; the
//! device's own key made; the vault's master key wrapped under it and the
//! key escrowed to the project's recovery key on every place it is named,
//! each whole; the key sealed last, under the moment of the next start, and
//! opened there -- or, where a passphrase opens the vault, wrapped last
//! under the image's key, and reached there by the image's passphrase; two
//! installations of one image sharing no key, on either way; and a power
//! cut before the seal or the key wrap leaving nothing that opens. And
//! atomos's NV indices defined once, as Setup defines them (decision 0094
//! as amended 2026-12-26). Needs `swtpm`, `tpm2-tools` and `openssl`.

use std::path::{Path, PathBuf};

use atomos_cryptography::password::Cost;
use atomos_cryptography::tpm::{self as binding, Device, Tpm};
use atomos_cryptography::tpm_policy::nv::NvIndex;
use atomos_journal::message::test_setup::{
    TEST_SETUP_ESCROWED_NOWHERE, TEST_SETUP_FAILED, TEST_SETUP_FOREIGN_INDEX,
    TEST_SETUP_INDEX_RESTORED, TEST_SETUP_INDICES_DEFINED, TEST_SETUP_INDICES_FOUND,
    TEST_SETUP_INSTALLED, TEST_SETUP_KEPT_UNWRITTEN, TEST_SETUP_KEPT_WRITTEN, TEST_SETUP_KEY_MADE,
    TEST_SETUP_MACHINE_RECORD_UNWRITTEN, TEST_SETUP_RECORD_LOWERED, TEST_SETUP_RECORD_RESTORED,
    TEST_SETUP_RECORD_UNWRITTEN,
};
use atomos_journal::{Priority, Recording};
use atomos_secret::{Buffer, SecretBox};
use atomos_test_setup::{Failure, nv_read, run, run_seated};
use atomos_testkit::tpm::{
    Emulator, Interposed, PARENTS, PolicyKey as PolicyKeyFile, TPM_CC_NV_WRITE,
};
use atomos_tpm::device::Kept;
use atomos_tpm::nv::Held;
use atomos_tpm::policy::{Moment, PolicyKey, SignedPolicy, policed};
use atomos_vault::administrator::PrivateKey;
use atomos_vault::{Escrow, MasterWrap, UnlockKey, Vault};

/// What a run said to the journal: each entry's priority, the name of the
/// catalogue's message it is an instance of, and its text.
type Said = Vec<(Priority, &'static str, String)>;

/// What `recording` kept, as [`Said`].
fn entries(recording: &Recording) -> Said {
    recording
        .entries
        .iter()
        .map(|entry| {
            (
                entry.priority,
                entry.message.map_or("-", |message| message.name),
                entry.text.clone(),
            )
        })
        .collect()
}

/// `run` with `words` on `emulator`.
fn ran(emulator: &Emulator, words: &[&Path]) -> (Result<(), Failure>, Said) {
    let words: Vec<String> = words
        .iter()
        .map(|word| word.display().to_string())
        .collect();
    let mut said = Recording::default();
    let result = run(
        Device::Emulator {
            port: emulator.port(),
        },
        &words,
        &mut said,
    );
    (result, entries(&said))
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
            Vault::create(&SecretBox::new(Box::from(PASSPHRASE)), Cost::FLOOR).expect("a vault");
        vault
            .put(
                "wlan_office",
                &Buffer::from(&b"the wireless passphrase"[..]),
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

    /// Its words where the TPM opens its vault, `places` after them.
    fn words<'a>(&'a self, places: &'a [PathBuf]) -> Vec<&'a Path> {
        let mut words = vec![
            Path::new("tpm"),
            self.key.as_path(),
            self.vault.as_path(),
            self.recovery.as_path(),
            self.policy.public(),
        ];
        words.extend(places.iter().map(PathBuf::as_path));
        words
    }

    /// Its words where a passphrase opens its vault, `places` after them.
    fn passphrase_words<'a>(&'a self, places: &'a [PathBuf]) -> Vec<&'a Path> {
        let mut words = vec![
            Path::new("passphrase"),
            self.key.as_path(),
            self.vault.as_path(),
            self.recovery.as_path(),
        ];
        words.extend(places.iter().map(PathBuf::as_path));
        words
    }
}

/// The image's passphrase, which its vault opens with.
const PASSPHRASE: &str = "the image's";

/// The key wrap and the master wrap beside the seal's place `place`, as a
/// start on a passphrase's way reads them.
fn wraps(place: &Path) -> (atomos_vault::KeyWrap, MasterWrap) {
    let key = atomos_tpm::device::wrapped_beside(place);
    (
        atomos_vault::KeyWrap::read(&std::fs::read_to_string(key).expect("a key wrap"))
            .expect("read"),
        beside(place).0,
    )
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
    let signature = image
        .policy
        .signed(&policed(&now), &moment.key().fingerprint(), directory);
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
        .filter(|(_, name, _)| *name == TEST_SETUP_KEY_MADE.name)
        .find_map(|(_, _, line)| line.strip_prefix(atomos_test_world::DEVICE_KEY_MADE))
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
        directory.path().join("esp0/EFI/ATOMOS/vault/vault.tpm"),
        blocked.join("vault.tpm"),
        directory.path().join("esp1/EFI/ATOMOS/vault/vault.tpm"),
    ];
    let (result, said) = ran(&tpm, &image.words(&places));
    result.expect("installed");
    let names: Vec<&str> = said.iter().map(|(_, name, _)| *name).collect();
    assert_eq!(
        names,
        [
            TEST_SETUP_KEPT_UNWRITTEN.name,
            TEST_SETUP_KEPT_WRITTEN.name,
            TEST_SETUP_KEPT_WRITTEN.name,
            TEST_SETUP_MACHINE_RECORD_UNWRITTEN.name,
            TEST_SETUP_KEY_MADE.name,
            TEST_SETUP_INSTALLED.name,
        ],
        "{said:?}"
    );
    let lines: Vec<&str> = said.iter().map(|(_, _, line)| line.as_str()).collect();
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
    assert!(
        lines[3].starts_with(
            "the machine record is not begun: no ESP that keeps the device's key was found as a \
             partition: "
        ),
        "{said:?}"
    );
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
        on_device.get("wlan_office").expect("held").expose_secret(),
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
            .join("esp/EFI/ATOMOS/vault/vault.tpm");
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

/// Verifies: REQ-VAULT-286. Technique: fault-injection (a power cut).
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
        directory.path().join("esp0/EFI/ATOMOS/vault/vault.tpm"),
        directory.path().join("esp1/EFI/ATOMOS/vault/vault.tpm"),
    ];
    let carried = std::fs::read_to_string(&image.vault).expect("read");
    let image_key = || UnlockKey::unsealed(&std::fs::read(&image.key).expect("read")).expect("32");
    let recipients = [image.holder.public().expect("public")];
    let kept = || {
        let key =
            PolicyKey::read(&std::fs::read(image.policy.public()).expect("read")).expect("a key");
        Kept::Sealed(Moment::new(key, [0; 32]))
    };
    // A cut: begun on both ESPs, never sealed -- its key's fingerprint.
    let cut_short = || {
        let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
        let parent = atomos_tpm::parent::take(&mut opened).expect("a parent");
        let begun = atomos_tpm::device::begin(
            &mut opened,
            &parent,
            (&carried, image_key()),
            &recipients,
            (&places, kept()),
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

/// Verifies: REQ-VAULT-286. Technique: fault-injection (a file system that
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
        (&places, Kept::Sealed(moment)),
    )
    .expect("begun");
    assert_eq!(
        format!("{begun:?}"),
        format!(
            "Begun {{ whole: [{:?}, {:?}], lacking: [], escrowed: true, ending: \"sealed\", .. }}",
            places[0], places[1]
        )
    );
    // A directory in each seal's place: no seal is written over it.
    for place in &places {
        std::fs::create_dir_all(place).expect("a directory");
    }
    let refused = begun.end(&mut opened, &parent).expect_err("sealed nowhere");
    assert!(
        matches!(
            &refused,
            atomos_tpm::device::Failure::KeptNowhere("sealed", lacking) if lacking.len() == 2
        ),
        "{refused:?}"
    );
    // Each place said with its file and the system's word.
    assert_eq!(
        refused.to_string(),
        format!(
            "the device's key was sealed on none of the 2 ESPs it was to be: the installation is \
             not whole ({0} was not put whole on its ESP: Is a directory (os error 21); {1} was \
             not put whole on its ESP: Is a directory (os error 21))",
            places[0].display(),
            places[1].display()
        )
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

/// Verifies: REQ-VAULT-286, REQ-VAULT-191, REQ-VAULT-249. Technique:
/// fault-injection -- the ESP's directory the device's files go in one the
/// installation cannot write in: on one ESP of two, then on both. Oracle:
/// specification
/// (D-20261224-0120: the seal last, only on an ESP whose escrow and master
/// wrap are whole; Q-315: the error said whole, naming the file): with one
/// ESP refused, it is named by the file refused and the system's word,
/// nothing is left on it, and the key is kept whole on the other; with
/// every one refused, nothing is installed, nothing written anywhere, and
/// each refusal is said with its file. The device's key is in no file of
/// either ESP in the clear, and this process can dump no core.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn an_esp_the_installation_cannot_write_is_named_and_left_as_it_was() {
    use atomos_testkit::faults::{Tree, cores_refused, holding};

    assert_eq!(cores_refused().current, Some(0));
    let directory = atomos_testkit::shallow::directory("test-setup-refused").expect("a directory");
    let at = directory.path();
    let image = Image::made(at);
    let tpm = machine(&at.join("machine"));
    let mut installing = Installing::on(&tpm, &image);
    let places = |first: usize| {
        [first, first + 1].map(|esp| {
            let place = at.join(format!("esp{esp}/EFI/ATOMOS/vault/vault.tpm"));
            std::fs::create_dir_all(place.parent().expect("its directory")).expect("made");
            place
        })
    };
    let (places, fresh) = (places(0), places(2));

    // One of two refused.
    let before = Tree::of(&at.join("esp0"));
    let begun = installing
        .begun(&places, &places[..1])
        .expect("begun on the other");
    let device_key = begun.vault().unlock_key().expose_secret().to_vec();
    let installed = installing.ended(begun);
    assert_eq!(
        installed
            .places
            .iter()
            .map(|(place, result)| (place, result.as_ref().map_err(std::io::Error::kind)))
            .collect::<Vec<_>>(),
        [
            (&places[0], Err(std::io::ErrorKind::PermissionDenied)),
            (&places[1], Ok(&())),
        ]
    );
    // The refused one said by its file -- the escrow, the first written --
    // and the system's word.
    let escrow = |place: &std::path::Path| atomos_tpm::device::beside(place).1;
    let unput = |place: &std::path::Path| {
        format!(
            "{} was not put whole on its ESP: Permission denied (os error 13)",
            escrow(place).display()
        )
    };
    assert_eq!(
        installed.places[0]
            .1
            .as_ref()
            .map_err(|why| atomos_error::said(why)),
        Err(unput(&places[0]))
    );
    assert_eq!(Tree::of(&at.join("esp0")), before, "nothing left on it");
    assert_eq!(opened_key(&tpm, &image, &places[1], at), device_key);
    for esp in ["esp0", "esp1"] {
        assert_eq!(
            holding(&at.join(esp), &device_key),
            Vec::<std::path::PathBuf>::new(),
            "{esp}"
        );
    }

    // Both of two fresh ones refused: nothing installed, nothing written.
    // The ESPs' trees alone: the TPM's own state beside them changes as it
    // is asked.
    let esps = || {
        (0..4)
            .map(|esp| Tree::of(&at.join(format!("esp{esp}"))))
            .collect::<Vec<_>>()
    };
    let before = esps();
    let nowhere = installing.begun(&fresh, &fresh).expect_err("kept nowhere");
    assert!(
        matches!(&nowhere, atomos_tpm::device::Failure::Nowhere(lacking) if lacking.len() == 2),
        "{nowhere:?}"
    );
    assert_eq!(
        nowhere.to_string(),
        format!(
            "the vault's master wrap and the key's escrow were written whole on none of the 2 ESPs \
             they were to be: the device's key is kept nowhere ({}; {})",
            unput(&fresh[0]),
            unput(&fresh[1])
        )
    );
    assert_eq!(esps(), before, "nothing written");
    // The installation before's seal where it cannot be taken away: nothing
    // is written, on that ESP or on the other, before it is.
    match installing.begun(&places, &places[1..]) {
        Err(atomos_tpm::device::Failure::Unremoved { place, why }) => {
            assert_eq!(place, places[1]);
            assert_eq!(why.kind(), std::io::ErrorKind::PermissionDenied);
        }
        other => panic!("the seal before stays: {other:?}"),
    }
    assert_eq!(esps(), before, "nothing written");
    assert_eq!(
        opened_key(&tpm, &image, &places[1], at),
        device_key,
        "the installation before opens as it did"
    );
}

/// Each place `failure` -- a device's key kept nowhere -- names, with what
/// was said of the file not put there.
fn said_nowhere(failure: Option<&atomos_tpm::device::Failure>) -> Vec<(PathBuf, String)> {
    match failure {
        Some(atomos_tpm::device::Failure::Nowhere(lacking)) => lacking
            .iter()
            .map(|(place, why)| (place.clone(), atomos_error::said(why)))
            .collect(),
        other => panic!("kept nowhere: {other:?}"),
    }
}

/// Verifies: REQ-VAULT-286, REQ-VAULT-285, REQ-VAULT-249. Technique:
/// fault-injection -- an image that carries no recovery key installed over
/// an installation before's escrow in a directory it cannot write; and no
/// ESP at all. Oracle: specification (D-20261224-0120: no escrow beside the
/// seal where the image carries no recovery key; Q-315: the error said
/// whole, naming the file): the escrow that cannot be taken away is named
/// with the system's word, nothing is installed and nothing written; with
/// no ESP the key is said kept nowhere, none given.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn an_escrow_before_that_stays_or_no_esp_keeps_the_key_nowhere_and_says_so() {
    use atomos_testkit::faults::{Tree, cores_refused};

    assert_eq!(cores_refused().current, Some(0));
    let directory =
        atomos_testkit::shallow::directory("test-setup-unescrowed").expect("a directory");
    let at = directory.path();
    let image = Image::made(at);
    let tpm = machine(&at.join("machine"));
    let mut installing = Installing::on(&tpm, &image);
    assert_eq!(
        installing.begun(&[], &[]).expect_err("no ESP").to_string(),
        "the vault's master wrap and the key's escrow were written whole on none of the 0 ESPs \
         they were to be: the device's key is kept nowhere (no ESP was given)"
    );
    installing.recipients.clear();
    let place = at.join("esp0/EFI/ATOMOS/vault/vault.tpm");
    let (_, escrow) = atomos_tpm::device::beside(&place);
    std::fs::create_dir_all(place.parent().expect("its directory")).expect("made");
    std::fs::write(&escrow, "an installation before's escrow").expect("written");
    let before = Tree::of(&at.join("esp0"));
    let refused = installing.begun(std::slice::from_ref(&place), std::slice::from_ref(&place));
    assert_eq!(
        said_nowhere(refused.as_ref().err()),
        [(
            place.clone(),
            format!(
                "{} was not put whole on its ESP: Permission denied (os error 13)",
                escrow.display()
            )
        )]
    );
    assert_eq!(Tree::of(&at.join("esp0")), before, "nothing written");
}

/// An installation of an image's vault on a machine's TPM, begun as often
/// as a test asks, each time under the moment of this start.
struct Installing {
    tpm: Tpm,
    parent: atomos_tpm::parent::StorageParent,
    carried: String,
    image_key: Vec<u8>,
    recipients: Vec<atomos_vault::administrator::PublicKey>,
    moment: Moment,
}

impl Installing {
    /// `image` to be installed on the machine whose TPM is `tpm`.
    fn on(tpm: &Emulator, image: &Image) -> Self {
        let key =
            PolicyKey::read(&std::fs::read(image.policy.public()).expect("read")).expect("a key");
        let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
        let parent = atomos_tpm::parent::take(&mut opened).expect("a parent");
        let moment = Moment::new(key, opened.pcrs(&[7]).expect("PCR 7")[0]);
        Self {
            tpm: opened,
            parent,
            carried: std::fs::read_to_string(&image.vault).expect("read"),
            image_key: std::fs::read(&image.key).expect("read"),
            recipients: vec![image.holder.public().expect("public")],
            moment,
        }
    }

    /// The installation begun on `places`, the directories of the seals'
    /// places of `unwritable` made ones it cannot write in while it is.
    fn begun(
        &mut self,
        places: &[PathBuf],
        unwritable: &[PathBuf],
    ) -> Result<atomos_tpm::device::Begun, atomos_tpm::device::Failure> {
        let refused = atomos_testkit::read_only::ReadOnly::of(
            unwritable
                .iter()
                .map(|place| place.parent().expect("its directory").to_owned()),
        )
        .expect("unwritable");
        let begun = atomos_tpm::device::begin(
            &mut self.tpm,
            &self.parent,
            (
                &self.carried,
                UnlockKey::unsealed(&self.image_key).expect("32"),
            ),
            &self.recipients,
            (places, Kept::Sealed(self.moment.clone())),
        );
        drop(refused);
        begun
    }

    /// `begun` ended: the key sealed where its files are whole.
    fn ended(&mut self, begun: atomos_tpm::device::Begun) -> atomos_tpm::device::Installed {
        begun
            .end(&mut self.tpm, &self.parent)
            .expect("installed where it could be")
    }
}

/// The device's key the seal at `place` opens to, its bytes.
fn opened_key(tpm: &Emulator, image: &Image, place: &Path, directory: &Path) -> Vec<u8> {
    opened(tpm, image, place, directory)
        .expose_secret()
        .to_vec()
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
    let place = directory.path().join("esp/EFI/ATOMOS/vault/vault.tpm");
    let (_, escrow_at) = atomos_tpm::device::beside(&place);
    std::fs::create_dir_all(escrow_at.parent().expect("a directory")).expect("made");
    std::fs::write(&escrow_at, "an installation before's").expect("written");
    std::fs::remove_file(&image.recovery).expect("removed");
    let (result, said) = ran(&tpm, &image.words(std::slice::from_ref(&place)));
    result.expect("installed");
    // Said once the installation is done, from what it says it did: after
    // the seal is written, before the key's line.
    let names: Vec<&str> = said.iter().map(|(_, name, _)| *name).collect();
    assert_eq!(
        names,
        [
            TEST_SETUP_KEPT_WRITTEN.name,
            TEST_SETUP_MACHINE_RECORD_UNWRITTEN.name,
            TEST_SETUP_ESCROWED_NOWHERE.name,
            TEST_SETUP_KEY_MADE.name,
            TEST_SETUP_INSTALLED.name,
        ],
        "{said:?}"
    );
    let lines: Vec<&str> = said.iter().map(|(_, _, line)| line.as_str()).collect();
    assert_eq!(
        lines[0],
        format!("the vault's seal is written on {}", place.display())
    );
    assert!(
        lines[1].starts_with(
            "the machine record is not begun: no ESP that keeps the device's key was found as a \
             partition: "
        ),
        "{said:?}"
    );
    assert_eq!(said[2].0, Priority::Warning);
    assert_eq!(
        lines[2],
        format!(
            "the image carries no recovery key at {}: the device's key is escrowed nowhere, \
             and is lost with its TPM",
            image.recovery.display()
        )
    );
    assert!(lines[3].starts_with(atomos_test_world::DEVICE_KEY_MADE));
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
        Err(Failure::Words(5))
    ));
    let mut words = image.words(&place);
    words[1] = &absent;
    assert!(matches!(
        ran(&tpm, &words).0,
        Err(Failure::Unread { path, .. }) if path == absent
    ));
    let short = directory.path().join("short");
    std::fs::write(&short, [7; 31]).expect("written");
    let mut words = image.words(&place);
    words[1] = &short;
    assert!(matches!(ran(&tpm, &words).0, Err(Failure::ImageKey(31))));
    let binary = directory.path().join("binary");
    std::fs::write(&binary, [0xff, 0xfe]).expect("written");
    let mut words = image.words(&place);
    words[2] = &binary;
    assert!(matches!(ran(&tpm, &words).0, Err(Failure::Vault)));
    let mut words = image.words(&place);
    words[3] = &image.vault;
    assert!(matches!(
        ran(&tpm, &words).0,
        Err(Failure::Recovery(path)) if path == image.vault
    ));
    let mut words = image.words(&place);
    words[3] = &binary;
    assert!(matches!(ran(&tpm, &words).0, Err(Failure::Recovery(_))));
    let mut words = image.words(&place);
    words[4] = &image.vault;
    assert!(matches!(
        ran(&tpm, &words).0,
        Err(Failure::Tpm(atomos_tpm::Error::PolicyKey(_)))
    ));
    // Another image's key opens not the vault the image carries.
    let other = directory.path().join("other");
    std::fs::write(&other, [7; 32]).expect("written");
    let mut words = image.words(&place);
    words[1] = &other;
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
    let device = result.as_ref().err().and_then(|failure| match failure {
        Failure::Device(device) => Some(device),
        _ => None,
    });
    let escrow = blocked
        .join(atomos_tpm::device::ESCROW)
        .display()
        .to_string();
    let unput = format!("{escrow} was not put whole on its ESP: File exists (os error 17)");
    assert_eq!(said_nowhere(device), [(blocked.join("vault.tpm"), unput)]);
    assert!(
        said.iter()
            .all(|(_, name, _)| *name != TEST_SETUP_INSTALLED.name),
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
    let refused = run(Device::Emulator { port }, &words, &mut Recording::default());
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

/// Verifies: REQ-TPM-22. Technique: partition -- the counter and the record
/// as the lay wrote them, a handle the TPM holds no index at, and words
/// that are no handle. Oracle: specification -- each index's data area
/// eight bytes, big-endian (decision 0094), the count the lay was given:
/// what `atomos-test-setup nv read` writes out is the TPM's own bytes,
/// which the claims of the minimum read beside atomos's reading of them.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn an_index_s_bytes_are_read_out_as_the_tpm_holds_them() {
    let directory = atomos_testkit::shallow::directory("test-setup-read").expect("a directory");
    let tpm = machine(directory.path());
    let device = Device::Emulator { port: tpm.port() };
    let laid = run(
        device,
        &["nv".to_owned(), "347".to_owned()],
        &mut Recording::default(),
    );
    assert!(laid.is_ok(), "{laid:?}");
    for index in [NvIndex::Minimum, NvIndex::Proven] {
        let read = nv_read(device, &format!("{:#x}", index.handle())).expect("read");
        assert_eq!(read, 347_u64.to_be_bytes(), "{index}");
    }
    assert!(matches!(
        nv_read(device, "0x01500fff"),
        Err(Failure::NoIndex(0x0150_0fff))
    ));
    assert!(matches!(
        nv_read(device, "01a70001"),
        Err(Failure::Handle(_))
    ));
}

/// Verifies: REQ-TPM-22, REQ-TPM-23. Technique: state transition -- no
/// index, then every index. Oracle: specification: the first run defines every index of
/// atomos's as Setup does, the minimum counted to the installed day and the
/// record written; a second run finds an index there and leaves it as it
/// is, and so does a run after the minimum was taken away: it stays missing.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn the_nv_indices_are_defined_once_as_setup_defines_them() {
    let directory = atomos_testkit::shallow::directory("test-setup-nv").expect("a directory");
    let tpm = machine(directory.path());
    let words = ["nv".to_owned(), "3".to_owned()];
    let mut said = Recording::default();
    let first = run(Device::Emulator { port: tpm.port() }, &words, &mut said);
    assert!(first.is_ok(), "{first:?}");
    assert_eq!(
        entries(&said),
        vec![(
            Priority::Info,
            TEST_SETUP_INDICES_DEFINED.name,
            "atomos's NV indices are defined as Setup defines them: the minimum counted to 3, \
             the record of the last version marked good at 3"
                .to_owned()
        )]
    );
    let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    let pcr_7 = opened.pcrs(&[7]).expect("PCR 7")[0];
    let policy = atomos_tpm::nv::proven_policy(&pcr_7);
    for (index, policy, held) in [
        (NvIndex::Minimum, &[][..], Held::Written(3)),
        (NvIndex::Proven, &policy[..], Held::Written(3)),
        (NvIndex::LedgerAnchor, &[][..], Held::Unwritten),
        (NvIndex::AnchorBegun, &[][..], Held::Unwritten),
        (NvIndex::Vouched, &[][..], Held::Unwritten),
        (NvIndex::RecordAnchor, &[][..], Held::Unwritten),
        (NvIndex::RecordBegun, &[][..], Held::Unwritten),
    ] {
        assert_eq!(
            atomos_tpm::nv::held(&mut opened, &parent, index, policy).expect("read"),
            held,
            "{index}"
        );
    }
    drop(opened);
    let mut again = Recording::default();
    let second = run(
        Device::Emulator { port: tpm.port() },
        &["nv".to_owned(), "9".to_owned()],
        &mut again,
    );
    assert!(second.is_ok(), "{second:?}");
    assert_eq!(
        entries(&again),
        vec![(
            Priority::Info,
            TEST_SETUP_INDICES_FOUND.name,
            format!(
                "the TPM holds an index at the handle of {}: the machine is installed already, \
                 and nothing is laid again",
                NvIndex::Minimum
            )
        )]
    );
    // The minimum taken away since, as a system holding the owner's empty
    // authorization takes it: a later start lays nothing, and it stays
    // missing -- Setup installs once, and nothing at run time defines.
    let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    opened
        .nv_undefine(
            parent.handle(),
            NvIndex::Minimum,
            &NvIndex::Minimum.name(&[], true),
        )
        .expect("taken away");
    drop(opened);
    let mut later = Recording::default();
    run(
        Device::Emulator { port: tpm.port() },
        &["nv".to_owned(), "9".to_owned()],
        &mut later,
    )
    .expect("nothing laid");
    assert_eq!(
        entries(&later),
        vec![(
            Priority::Info,
            TEST_SETUP_INDICES_FOUND.name,
            format!(
                "the TPM holds an index at the handle of {}: the machine is installed already, \
                 and nothing is laid again",
                NvIndex::Proven
            )
        )]
    );
    let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    assert_eq!(
        atomos_tpm::nv::held(&mut opened, &parent, NvIndex::Minimum, &[]).expect("read"),
        Held::Absent
    );
}

/// Verifies: REQ-CLUSTER-322, REQ-TPM-22. Requirement: simpler-r55 E1 --
/// the sites' agreement member's two indices laid beside atomos's on a
/// machine whose image holds a seat alone, unwritten, never by the lay
/// every machine's installation asks. Technique: equivalence partitioning
/// (an image with a seat). Oracle: the TPM's own answers, and the line
/// said.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_seat_s_image_has_the_member_s_two_indices_laid_beside_atomos_s() {
    let directory = atomos_testkit::shallow::directory("test-setup-seat").expect("a directory");
    let tpm = machine(directory.path());
    let seat = directory.path().join("settings");
    std::fs::write(&seat, "name gw\n").expect("the image's seat");
    let mut said = Recording::default();
    run_seated(
        Device::Emulator { port: tpm.port() },
        &["nv".to_owned(), "3".to_owned()],
        &seat,
        &mut said,
    )
    .expect("laid");
    assert_eq!(
        entries(&said),
        vec![(
            Priority::Info,
            TEST_SETUP_INDICES_DEFINED.name,
            "atomos's NV indices are defined as Setup defines them: the minimum counted to 3, \
             the record of the last version marked good at 3, and the sites' agreement member's \
             two for the image's seat"
                .to_owned()
        )]
    );
    let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    for index in NvIndex::SEAT {
        assert_eq!(
            atomos_tpm::nv::held(&mut opened, &parent, index, &[]).expect("read"),
            Held::Unwritten,
            "{index}"
        );
    }
}

/// Verifies: REQ-TPM-22, REQ-TPM-23. Technique: state transition -- every
/// index defined and the minimum counted part of the way, the record never
/// written, as a restart at the first start leaves a lay it cut off; then
/// finished. Oracle: specification: the next run finishes the lay as
/// Setup's act asked again does -- the minimum counted to the installed
/// day, the record written -- and says so; the run after finds it
/// installed and lays nothing.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_lay_a_restart_cut_off_is_finished_at_the_next_start() {
    let directory = atomos_testkit::shallow::directory("test-setup-cut").expect("a directory");
    let tpm = machine(directory.path());
    let device = || Device::Emulator { port: tpm.port() };
    // Cut off while it counted: every index defined, the minimum counted to
    // 2 of 5, the record never written.
    let mut opened = Tpm::open(device()).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    let pcr_7 = opened.pcrs(&[7]).expect("PCR 7")[0];
    let policy = atomos_tpm::nv::proven_policy(&pcr_7);
    for index in NvIndex::ALL {
        let policy: &[u8] = if index.policed() { &policy } else { &[] };
        atomos_tpm::nv::define(&mut opened, &parent, index, policy).expect("defined");
    }
    for _ in 0..2 {
        atomos_tpm::nv::increment(
            &mut opened,
            &parent,
            atomos_cryptography::tpm_policy::nv::Counter::Minimum,
        )
        .expect("counted");
    }
    drop(opened);
    let mut said = Recording::default();
    run(device(), &["nv".to_owned(), "5".to_owned()], &mut said).expect("finished");
    assert_eq!(
        entries(&said),
        vec![(
            Priority::Info,
            TEST_SETUP_INDICES_DEFINED.name,
            "atomos's NV indices are defined as Setup defines them, a lay cut off before its end \
             finished: the minimum counted to 5, the record of the last version marked good at 5"
                .to_owned()
        )]
    );
    let mut opened = Tpm::open(device()).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    for (index, policy) in [(NvIndex::Minimum, &[][..]), (NvIndex::Proven, &policy[..])] {
        assert_eq!(
            atomos_tpm::nv::held(&mut opened, &parent, index, policy).expect("read"),
            Held::Written(5),
            "{index}"
        );
    }
    drop(opened);
    // Finished, it is installed: the next run lays nothing.
    let mut again = Recording::default();
    run(device(), &["nv".to_owned(), "9".to_owned()], &mut again).expect("nothing laid");
    assert_eq!(
        entries(&again),
        vec![(
            Priority::Info,
            TEST_SETUP_INDICES_FOUND.name,
            format!(
                "the TPM holds an index at the handle of {}: the machine is installed already, \
                 and nothing is laid again",
                NvIndex::Minimum
            )
        )]
    );
}

/// Verifies: REQ-TPM-22, REQ-TPM-23. Technique: state transition, fault
/// injection -- PCR 10 measured beside the record's write in every session
/// it is asked in, as the kernel measures the modules it loads at a first
/// start: the lay refused, every index defined and the minimum counted, the
/// record never written; then a start that measures nothing beside it.
/// Oracle: specification: the refusal is said with its count and command,
/// and the next run finishes the lay -- the record written at the
/// installed day -- and says so.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_lay_refused_at_the_record_s_write_is_finished_at_the_next_start() {
    let directory = atomos_testkit::shallow::directory("test-setup-measured").expect("a directory");
    let tpm = machine(directory.path());
    let interposed = Interposed::before(&tpm);
    interposed.measuring(|code| (code == TPM_CC_NV_WRITE).then_some(10));
    let words = ["nv".to_owned(), "5".to_owned()];
    let mut said = Recording::default();
    let refused = run(
        Device::Emulator {
            port: interposed.port(),
        },
        &words,
        &mut said,
    );
    assert!(
        matches!(
            &refused,
            Err(Failure::Tpm(atomos_tpm::Error::Tpm(
                binding::Error::PcrsChanged("TPM2_NV_Write", 30)
            )))
        ),
        "{refused:?}"
    );
    assert_eq!(interposed.asked(TPM_CC_NV_WRITE), 30);
    let _failed = atomos_test_setup::ended(refused, &mut said);
    assert_eq!(
        entries(&said),
        vec![(
            Priority::Error,
            TEST_SETUP_FAILED.name,
            "a PCR was measured during each of 30 attempts at TPM2_NV_Write, each in a session \
             of its own; the TPM was too busy to ask"
                .to_owned()
        )]
    );
    let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    let pcr_7 = opened.pcrs(&[7]).expect("PCR 7")[0];
    let policy = atomos_tpm::nv::proven_policy(&pcr_7);
    assert_eq!(
        atomos_tpm::nv::held(&mut opened, &parent, NvIndex::Minimum, &[]).expect("read"),
        Held::Written(5)
    );
    assert_eq!(
        atomos_tpm::nv::held(&mut opened, &parent, NvIndex::Proven, &policy).expect("read"),
        Held::Unwritten
    );
    drop(opened);
    let mut next = Recording::default();
    run(Device::Emulator { port: tpm.port() }, &words, &mut next).expect("finished");
    assert_eq!(
        entries(&next),
        vec![(
            Priority::Info,
            TEST_SETUP_INDICES_DEFINED.name,
            "atomos's NV indices are defined as Setup defines them, a lay cut off before its end \
             finished: the minimum counted to 5, the record of the last version marked good at 5"
                .to_owned()
        )]
    );
    let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    assert_eq!(
        atomos_tpm::nv::held(&mut opened, &parent, NvIndex::Proven, &policy).expect("read"),
        Held::Written(5)
    );
}

/// Verifies: REQ-TPM-22. Technique: state transition -- written, lowered,
/// written back. Oracle: specification: the breaker's `lower` keeps the
/// record's count and writes it one lower, under its write policy, PCR 7
/// of the start; `restore` writes the kept count back; each said.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn the_record_is_lowered_by_one_and_written_back_by_the_machine_s_branch() {
    let directory = atomos_testkit::shallow::directory("test-setup-lower").expect("a directory");
    let tpm = machine(directory.path());
    let device = || Device::Emulator { port: tpm.port() };
    let mut said = Recording::default();
    run(device(), &["nv".to_owned(), "347".to_owned()], &mut said).expect("provisioned");
    let kept = directory.path().join("kept");
    let words = |act: &str| ["nv".to_owned(), act.to_owned(), kept.display().to_string()];
    run(device(), &words("lower"), &mut said).expect("lowered");
    assert_eq!(std::fs::read(&kept).expect("kept"), 347u64.to_be_bytes());
    let record = || {
        let mut opened = Tpm::open(device()).expect("the TPM");
        let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
        let pcr_7 = opened.pcrs(&[7]).expect("PCR 7")[0];
        atomos_tpm::nv::held(
            &mut opened,
            &parent,
            NvIndex::Proven,
            &atomos_tpm::nv::proven_policy(&pcr_7),
        )
        .expect("read")
    };
    assert_eq!(record(), Held::Written(346));
    run(device(), &words("restore"), &mut said).expect("written back");
    assert_eq!(record(), Held::Written(347));
    assert_eq!(
        entries(&said)[1..],
        [
            (
                Priority::Info,
                TEST_SETUP_RECORD_LOWERED.name,
                "the record of the last version proven, 0x01a70002 is lowered from 347 to 346"
                    .to_owned()
            ),
            (
                Priority::Info,
                TEST_SETUP_RECORD_RESTORED.name,
                "the record of the last version proven, 0x01a70002 is written back to 347"
                    .to_owned()
            ),
        ]
    );
}

/// Verifies: REQ-TPM-22. Technique: state transition -- atomos's index,
/// another program's at its handle, atomos's again; and the other
/// program's taken away before the mend. Oracle: specification: `foreign`
/// keeps which index it took the place of and sets one atomos refuses for
/// what it is; `own` puts atomos's back as Setup defines it, and refuses
/// where the other program's is not there as it was set.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn another_program_s_index_is_set_at_the_anchor_s_handle_and_atomos_s_put_back() {
    let directory = atomos_testkit::shallow::directory("test-setup-foreign").expect("a directory");
    let tpm = machine(directory.path());
    let device = || Device::Emulator { port: tpm.port() };
    let mut said = Recording::default();
    run(device(), &["nv".to_owned(), "3".to_owned()], &mut said).expect("provisioned");
    let kept = directory.path().join("kept");
    let words = |act: &str| ["nv".to_owned(), act.to_owned(), kept.display().to_string()];
    let anchor = || {
        let mut opened = Tpm::open(device()).expect("the TPM");
        let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
        atomos_tpm::nv::held(&mut opened, &parent, NvIndex::LedgerAnchor, &[])
    };
    run(device(), &words("foreign"), &mut said).expect("another program's set");
    assert_eq!(
        std::fs::read_to_string(&kept).expect("kept"),
        "0x01a70003\n"
    );
    assert!(
        matches!(
            anchor(),
            Err(atomos_tpm::Error::Foreign {
                index: NvIndex::LedgerAnchor,
                ..
            })
        ),
        "{:?}",
        anchor()
    );
    run(device(), &words("own"), &mut said).expect("atomos's put back");
    assert_eq!(anchor().expect("read"), Held::Unwritten);
    // The other program's taken away before the mend: refused, as what
    // refused it would have touched it.
    run(device(), &words("foreign"), &mut said).expect("another program's set");
    let mut opened = Tpm::open(device()).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    let found = opened
        .nv_found(NvIndex::LedgerAnchor)
        .expect("asked")
        .expect("there");
    opened
        .nv_undefine(parent.handle(), NvIndex::LedgerAnchor, &found.name)
        .expect("taken away");
    drop(opened);
    let touched = run(device(), &words("own"), &mut said);
    assert!(
        matches!(touched, Err(Failure::Touched(NvIndex::LedgerAnchor))),
        "{touched:?}"
    );
    assert_eq!(
        entries(&said)[1..3],
        [
            (
                Priority::Info,
                TEST_SETUP_FOREIGN_INDEX.name,
                "another program's index is defined at the handle of the velocity brake's ledger \
                 anchor, 0x01a70003"
                    .to_owned()
            ),
            (
                Priority::Info,
                TEST_SETUP_INDEX_RESTORED.name,
                "the velocity brake's ledger anchor, 0x01a70003 is defined again as atomos Setup \
                 defines it"
                    .to_owned()
            ),
        ]
    );
}

/// Verifies: REQ-TPM-22. Technique: partition -- each `nv` act before
/// atomos's indices are defined, with a kept file it cannot write or read,
/// with one of another shape, and the anchor's begin record taken and put
/// back with its count. Oracle: specification: each refuses for what it is
/// and leaves the TPM as it was; the begin record comes back with the count
/// it held.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn each_nv_act_refuses_what_it_cannot_do_and_puts_back_what_it_took() {
    let directory = atomos_testkit::shallow::directory("test-setup-acts").expect("a directory");
    let tpm = machine(directory.path());
    let device = || Device::Emulator { port: tpm.port() };
    let mut said = Recording::default();
    let kept = directory.path().join("kept");
    let words =
        |act: &str, kept: &Path| ["nv".to_owned(), act.to_owned(), kept.display().to_string()];
    assert!(matches!(
        run(device(), &words("another", &kept), &mut said),
        Err(Failure::Words(3))
    ));
    // Nothing defined yet: the record and the anchor are said missing.
    assert!(matches!(
        run(device(), &words("lower", &kept), &mut said),
        Err(Failure::Record("not defined"))
    ));
    assert!(matches!(
        run(device(), &words("foreign", &kept), &mut said),
        Err(Failure::Tpm(atomos_tpm::Error::Missing(
            NvIndex::LedgerAnchor
        )))
    ));
    run(device(), &["nv".to_owned(), "3".to_owned()], &mut said).expect("provisioned");
    // A kept file that cannot be written: refused before anything changes.
    let unkept = directory.path().to_path_buf();
    assert!(matches!(
        run(device(), &words("lower", &unkept), &mut said),
        Err(Failure::Unkept { .. })
    ));
    assert!(matches!(
        run(device(), &words("foreign", &unkept), &mut said),
        Err(Failure::Unkept { .. })
    ));
    // A kept file of another shape: refused.
    std::fs::write(&kept, [1, 2, 3]).expect("written");
    assert!(matches!(
        run(device(), &words("restore", &kept), &mut said),
        Err(Failure::Kept { bytes: 3, .. })
    ));
    std::fs::write(&kept, "nothing\n").expect("written");
    assert!(matches!(
        run(device(), &words("own", &kept), &mut said),
        Err(Failure::Unnamed { .. })
    ));
    let mut opened = Tpm::open(device()).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    assert_eq!(
        atomos_tpm::nv::held(&mut opened, &parent, NvIndex::LedgerAnchor, &[]).expect("read"),
        Held::Unwritten
    );
    // The anchor counted, its begin record not yet written: taken as it is,
    // and put back unwritten.
    atomos_tpm::nv::increment(
        &mut opened,
        &parent,
        atomos_cryptography::tpm_policy::nv::Counter::LedgerAnchor,
    )
    .expect("begun");
    drop(opened);
    run(device(), &words("foreign", &kept), &mut said).expect("another program's set");
    assert_eq!(
        std::fs::read_to_string(&kept).expect("kept"),
        "0x01a70004\n"
    );
    run(device(), &words("own", &kept), &mut said).expect("atomos's put back");
    let mut opened = Tpm::open(device()).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    assert_eq!(
        atomos_tpm::nv::held(&mut opened, &parent, NvIndex::AnchorBegun, &[]).expect("read"),
        Held::Unwritten
    );
    // The anchor begun: the record of its begin is taken, and put back with
    // the count it held.
    atomos_tpm::nv::write(
        &mut opened,
        &parent,
        atomos_cryptography::tpm_policy::nv::Record::AnchorBegun,
        &[],
        &atomos_cryptography::tpm::NvWriter::Own,
        5,
    )
    .expect("recorded");
    drop(opened);
    run(device(), &words("foreign", &kept), &mut said).expect("another program's set");
    assert_eq!(
        std::fs::read_to_string(&kept).expect("kept"),
        "0x01a70004 5\n"
    );
    run(device(), &words("own", &kept), &mut said).expect("atomos's put back");
    let mut opened = Tpm::open(device()).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    assert_eq!(
        atomos_tpm::nv::held(&mut opened, &parent, NvIndex::AnchorBegun, &[]).expect("read"),
        Held::Written(5)
    );
}

/// Verifies: REQ-TPM-22. Technique: state transition -- the record defined
/// again and never written, then PCR 7 changed under it; the record of the
/// anchor's begin taken away beside a counted anchor; a kept count that is
/// no number. Oracle: specification: a record never written is said and
/// nothing lowered; one of another Secure Boot state, and a begin record
/// missing, refused for what they are; a count that does not read refused
/// before anything is asked.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn indices_in_states_setup_never_leaves_are_said_for_what_they_are() {
    let directory = atomos_testkit::shallow::directory("test-setup-states").expect("a directory");
    let tpm = machine(directory.path());
    let device = || Device::Emulator { port: tpm.port() };
    let mut said = Recording::default();
    run(device(), &["nv".to_owned(), "3".to_owned()], &mut said).expect("provisioned");
    let kept = directory.path().join("kept");
    let words = |act: &str| ["nv".to_owned(), act.to_owned(), kept.display().to_string()];
    // The record defined again, never written: nothing lowered.
    let mut opened = Tpm::open(device()).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("the parent");
    let pcr_7 = opened.pcrs(&[7]).expect("PCR 7")[0];
    let policy = atomos_tpm::nv::proven_policy(&pcr_7);
    opened
        .nv_undefine(
            parent.handle(),
            NvIndex::Proven,
            &NvIndex::Proven.name(&policy, true),
        )
        .expect("taken away");
    atomos_tpm::nv::define(&mut opened, &parent, NvIndex::Proven, &policy).expect("defined");
    // The record of the anchor's begin taken away, the anchor counted.
    opened
        .nv_undefine(
            parent.handle(),
            NvIndex::AnchorBegun,
            &NvIndex::AnchorBegun.name(&[], false),
        )
        .expect("taken away");
    atomos_tpm::nv::increment(
        &mut opened,
        &parent,
        atomos_cryptography::tpm_policy::nv::Counter::LedgerAnchor,
    )
    .expect("counted");
    drop(opened);
    run(device(), &words("lower"), &mut said).expect("nothing lowered");
    assert!(!kept.exists());
    assert!(matches!(
        run(device(), &words("foreign"), &mut said),
        Err(Failure::Tpm(atomos_tpm::Error::Missing(
            NvIndex::AnchorBegun
        )))
    ));
    // PCR 7 changed: the record is of another Secure Boot state.
    tpm.extend(7, b"another authority in db");
    assert!(matches!(
        run(device(), &words("lower"), &mut said),
        Err(Failure::Record("written under another policy"))
    ));
    // A kept count that is no number, or of an index that holds none.
    for text in ["0x01a70004 many\n", "0x01a70003 5\n"] {
        std::fs::write(&kept, text).expect("written");
        assert!(matches!(
            run(device(), &words("own"), &mut said),
            Err(Failure::Unnamed { .. })
        ));
    }
    assert!(
        entries(&said)
            .iter()
            .any(|(priority, name, line)| *priority == Priority::Info
                && *name == TEST_SETUP_RECORD_UNWRITTEN.name
                && line.ends_with("is not written: nothing lowered"))
    );
}

/// Verifies: REQ-VAULT-346. Technique: partition. Oracle: specification.
/// The words of a passphrase's way are counted as that way's, and a way it
/// does not know is refused by its words, nothing installed.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_way_it_does_not_know_and_a_passphrase_s_way_short_of_words_are_refused() {
    let directory = atomos_testkit::shallow::directory("test-setup-words").expect("a directory");
    let image = Image::made(directory.path());
    let tpm = machine(&directory.path().join("machine"));
    let place = [directory.path().join("esp/vault.tpm")];
    assert!(matches!(
        ran(&tpm, &image.passphrase_words(&[])).0,
        Err(Failure::Words(4))
    ));
    let mut words = image.words(&place);
    words[0] = Path::new("pin");
    assert!(matches!(ran(&tpm, &words).0, Err(Failure::Words(6))));
    assert!(!place[0].exists() && !atomos_tpm::device::wrapped_beside(&place[0]).exists());
}

/// Verifies: REQ-VAULT-346, REQ-VAULT-286. Technique: state transition.
/// Oracle: D-20261224-0120. Where a passphrase opens the vault, the
/// installation ends with the device's key wrapped under the image's key on
/// each place it can write -- a place it cannot said at the warning level --
/// and no seal: the image's passphrase reaches the device's key there,
/// which opens the master wrap beside it and is the key the escrow gives
/// the recovery key's holder; the image's own key opens no part the device
/// keeps but the key wrap.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn on_a_passphrase_s_way_the_device_s_key_is_wrapped_under_the_image_s_key_last() {
    let directory = atomos_testkit::shallow::directory("test-setup-wrapped").expect("a directory");
    let image = Image::made(directory.path());
    let tpm = machine(&directory.path().join("machine"));
    let blocked = directory.path().join("a file");
    std::fs::write(&blocked, "where a directory goes").expect("written");
    let places = [
        directory.path().join("esp0/EFI/ATOMOS/vault/vault.tpm"),
        blocked.join("vault.tpm"),
        directory.path().join("esp1/EFI/ATOMOS/vault/vault.tpm"),
    ];
    // A seal an installation before left on a place: taken away.
    std::fs::create_dir_all(places[2].parent().expect("a directory")).expect("made");
    std::fs::write(&places[2], "an installation before's seal").expect("written");
    let (result, said) = ran(&tpm, &image.passphrase_words(&places));
    result.expect("installed");
    let names: Vec<&str> = said.iter().map(|(_, name, _)| *name).collect();
    assert_eq!(
        names,
        [
            TEST_SETUP_KEPT_UNWRITTEN.name,
            TEST_SETUP_KEPT_WRITTEN.name,
            TEST_SETUP_KEPT_WRITTEN.name,
            TEST_SETUP_MACHINE_RECORD_UNWRITTEN.name,
            TEST_SETUP_KEY_MADE.name,
            TEST_SETUP_INSTALLED.name,
        ],
        "{said:?}"
    );
    let lines: Vec<&str> = said.iter().map(|(_, _, line)| line.as_str()).collect();
    assert_eq!(said[0].0, Priority::Warning);
    assert!(
        lines[0].starts_with(&format!(
            "the vault's key wrap could not be written on {}: ",
            places[1].display()
        )),
        "{said:?}"
    );
    for (line, place) in lines[1..3].iter().zip([&places[0], &places[2]]) {
        assert_eq!(
            *line,
            format!("the vault's key wrap is written on {}", place.display())
        );
    }
    assert!(
        lines[3].starts_with(
            "the machine record is not begun: no ESP that keeps the device's key was found as a \
             partition: "
        ),
        "{said:?}"
    );
    let fingerprint = made(&said);
    let carried = std::fs::read_to_string(&image.vault).expect("read");
    for place in [&places[0], &places[2]] {
        assert!(!place.exists(), "a seal at {}", place.display());
        let kept = [wraps(place)];
        let (on_device, at) = Vault::open_on_device_by_passphrase(
            &carried,
            &SecretBox::new(Box::from(PASSPHRASE)),
            &kept,
        )
        .expect("the image's passphrase opens it");
        assert_eq!(at, 0);
        let key = on_device.unlock_key();
        assert_eq!(key.fingerprint().expect("derived"), fingerprint);
        assert_eq!(
            on_device.get("wlan_office").expect("held").expose_secret(),
            b"the wireless passphrase"
        );
        let (_, escrow) = beside(place);
        assert_eq!(escrow.device(), fingerprint);
        let recovered = escrow
            .opened(&image.holder)
            .expect("the recovery key opens it");
        assert_eq!(recovered.expose_secret(), key.expose_secret());
        // The image's own key opens no master wrap the device keeps.
        let image_key = UnlockKey::unsealed(&std::fs::read(&image.key).expect("read")).expect("32");
        assert!(matches!(
            Vault::open_on_device(&carried, &kept[0].1, image_key),
            Err(atomos_vault::Error::DeviceMaster)
        ));
    }
    assert!(!blocked.join("unlock").exists());
}

/// Verifies: REQ-VAULT-346, REQ-VAULT-283. Technique: pairwise (two
/// installations of one image). Oracle: D-20261224-0120, "two devices of
/// one image never share it". On a passphrase's way the one passphrase of
/// the image opens each machine with its own key: their keys, fingerprints,
/// pool keys and early keys differ, and one machine's key wrap beside the
/// other's master wrap opens nothing. The breaker, run here: a key wrap
/// made of the first's key -- one key for both -- gives the first's early
/// key, which the checks refuse.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn on_a_passphrase_s_way_two_installations_of_one_image_share_no_key() {
    let directory =
        atomos_testkit::shallow::directory("test-setup-two-wrapped").expect("a directory");
    let image = Image::made(directory.path());
    let carried = std::fs::read_to_string(&image.vault).expect("read");
    let passphrase = SecretBox::new(Box::from(PASSPHRASE));
    let mut installed = Vec::new();
    for name in ["first", "second"] {
        let tpm = machine(&directory.path().join(name));
        let place = directory
            .path()
            .join(name)
            .join("esp/EFI/ATOMOS/vault/vault.tpm");
        let (result, said) = ran(&tpm, &image.passphrase_words(std::slice::from_ref(&place)));
        result.expect("installed");
        let kept = wraps(&place);
        let (vault, _) =
            Vault::open_on_device_by_passphrase(&carried, &passphrase, std::slice::from_ref(&kept))
                .expect("it opens");
        assert_eq!(
            vault.unlock_key().fingerprint().expect("derived"),
            made(&said)
        );
        installed.push((vault, kept));
    }
    let keys: Vec<_> = installed
        .iter()
        .map(|(vault, _)| {
            (
                *vault.unlock_key().expose_secret(),
                *vault.pool_key("data").expect("a key").expose_secret(),
                *vault.early_key().expect("derived").expose_secret(),
            )
        })
        .collect();
    assert_ne!(keys[0].0, keys[1].0);
    assert_ne!(keys[0].1, keys[1].1);
    assert_ne!(keys[0].2, keys[1].2);
    // One machine's key wrap beside the other's master wrap: the image's
    // passphrase, and a device not whole.
    let crossed = [(installed[0].1.0.clone(), installed[1].1.1.clone())];
    assert!(matches!(
        Vault::open_on_device_by_passphrase(&carried, &passphrase, &crossed),
        Err(atomos_vault::Error::DeviceKey)
    ));
    // The breaker: the second machine given the first's key -- its key
    // wrap made of the first's key under the image's -- opens with the
    // first's key and gives the first's early key, which the checks above
    // refuse.
    let image_key = UnlockKey::unsealed(&std::fs::read(&image.key).expect("read")).expect("32");
    let shared = Vault::open_with(&carried, image_key)
        .expect("it opens")
        .key_wrapped_for(installed[0].0.unlock_key())
        .expect("wrapped");
    let (broken, _) = Vault::open_on_device_by_passphrase(
        &carried,
        &passphrase,
        &[(shared, installed[0].1.1.clone())],
    )
    .expect("it opens");
    assert_eq!(
        *broken.early_key().expect("derived").expose_secret(),
        keys[0].2
    );
}

/// Verifies: REQ-VAULT-286. Technique: fault-injection (a power cut).
/// Oracle: specification. On a passphrase's way an installation cut after
/// the escrow and the master wrap and before the key wrap leaves no key
/// wrap, so the image's passphrase reaches nothing -- and the key wrap of a
/// whole installation before is taken away before anything is written, so
/// no start reaches a key whose master wrap is gone.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn on_a_passphrase_s_way_a_power_cut_before_the_key_wrap_leaves_nothing_that_opens() {
    let directory =
        atomos_testkit::shallow::directory("test-setup-cut-wrapped").expect("a directory");
    let image = Image::made(directory.path());
    let tpm = machine(&directory.path().join("machine"));
    let places = [directory.path().join("esp0/EFI/ATOMOS/vault/vault.tpm")];
    let carried = std::fs::read_to_string(&image.vault).expect("read");
    let (result, _) = ran(&tpm, &image.passphrase_words(&places));
    result.expect("installed");
    assert!(atomos_tpm::device::wrapped_beside(&places[0]).exists());
    // Cut: begun, never ended.
    let mut opened = Tpm::open(Device::Emulator { port: tpm.port() }).expect("the TPM");
    let parent = atomos_tpm::parent::take(&mut opened).expect("a parent");
    let image_key = UnlockKey::unsealed(&std::fs::read(&image.key).expect("read")).expect("32");
    let begun = atomos_tpm::device::begin(
        &mut opened,
        &parent,
        (&carried, image_key),
        &[image.holder.public().expect("public")],
        (&places, Kept::Wrapped),
    )
    .expect("begun");
    assert!(format!("{begun:?}").contains("ending: \"wrapped\""));
    drop(begun);
    assert!(!atomos_tpm::device::wrapped_beside(&places[0]).exists());
    assert!(!places[0].exists());
    // What a start finds: no key wrap, and the image's passphrase said as
    // such -- a device not whole, never a wrong passphrase.
    assert!(matches!(
        Vault::open_on_device_by_passphrase(&carried, &SecretBox::new(Box::from(PASSPHRASE)), &[]),
        Err(atomos_vault::Error::DeviceKey)
    ));
    // Setup again installs whole.
    let (result, said) = ran(&tpm, &image.passphrase_words(&places));
    result.expect("installed");
    let (vault, _) = Vault::open_on_device_by_passphrase(
        &carried,
        &SecretBox::new(Box::from(PASSPHRASE)),
        &[wraps(&places[0])],
    )
    .expect("it opens");
    assert_eq!(
        vault.unlock_key().fingerprint().expect("derived"),
        made(&said)
    );
}
