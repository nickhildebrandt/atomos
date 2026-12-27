// SPDX-License-Identifier: Apache-2.0

//! The secrets a machine keeps sealed on its ESP -- the SSH host key, the
//! vault's passphrase -- handed on by PID 1 where they are sealed as atomos
//! seals them, refused and said where they are not (decisions 0065, 0258),
//! and the full seal spread over the boot set's ESPs: held to credentials
//! systemd 257 sealed itself (`atomos_testkit::credentials`). Their form is
//! the interface's, and held there.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_init::sealed_key::{Handed, Spread, hand, spread_onto};
use atomos_init_interface::policy;
use atomos_init_interface::sealed_key::{Form, HOST_KEY, Kept, LARGEST, Refusal, Sealing, VAULT};
use atomos_testkit::credentials::{HOST, NULL, POLICY_KEY, SEALED as SEALED_SO, STAGED};

/// A directory of the test's own.
fn directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-init-sealed-")
        .tempdir()
        .expect("a directory")
}

/// `esp` given `credential` as its sealed key, and `root` the image's PCR
/// public key where `key` is one, as PID 1 has them when it hands it on.
fn laid(esp: &Path, root: &Path, credential: &[u8], key: Option<&[u8]>) {
    let sealed = esp.join(HOST_KEY.sealed);
    std::fs::create_dir_all(sealed.parent().expect("a directory")).expect("made");
    std::fs::write(&sealed, credential).expect("written");
    if let Some(key) = key {
        let policy = root.join(policy::TO);
        std::fs::create_dir_all(&policy).expect("made");
        std::fs::write(policy.join(policy::KEY), key).expect("written");
    }
}

/// The mode of the file at `path`, without its type.
fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).expect("there").permissions().mode() & 0o777
}

#[test]
fn a_key_sealed_as_atomos_seals_it_is_handed_on_as_it_was_read() {
    let (esp, root) = (directory(), directory());
    laid(esp.path(), root.path(), SEALED_SO, Some(POLICY_KEY));
    assert_eq!(
        hand(esp.path(), root.path(), &HOST_KEY).expect("handed"),
        Handed::Handed(Form::Full)
    );
    let handed = root.path().join(HOST_KEY.handed);
    assert_eq!(std::fs::read(&handed).expect("there"), SEALED_SO);
    assert_eq!(mode(&handed), 0o400);
    assert!(!root.path().join(HOST_KEY.refused).exists());
    // Where PID 1 lays it and the unit that opens it looks.
    assert_eq!(HOST_KEY.handed, "run/atomos-init/ssh-host-key.tpm");
    assert_eq!(HOST_KEY.refused, "run/atomos-init/ssh-host-key-refused");
    assert_eq!(HOST_KEY.sealed, "EFI/atomos/ssh/host.tpm");
}

#[test]
fn a_key_sealed_otherwise_is_refused_and_why_is_left_for_the_claim() {
    for (credential, key, refusal) in [
        (NULL, Some(POLICY_KEY), Refusal::Sealed(Sealing::Null)),
        (HOST, Some(POLICY_KEY), Refusal::Sealed(Sealing::Host)),
        (SEALED_SO, Some(&b"another key"[..]), Refusal::OtherKey),
        // An image fitted for a test without a signed policy holds nothing
        // to it.
        (SEALED_SO, None, Refusal::NoPolicy),
    ] {
        let (esp, root) = (directory(), directory());
        laid(esp.path(), root.path(), credential, key);
        assert_eq!(
            hand(esp.path(), root.path(), &HOST_KEY).expect("refused"),
            Handed::Refused(refusal.clone())
        );
        let refused = root.path().join(HOST_KEY.refused);
        assert_eq!(
            std::fs::read_to_string(&refused).expect("there"),
            format!("{}\n", atomos_error::said(&refusal))
        );
        assert_eq!(mode(&refused), 0o444);
        assert!(!root.path().join(HOST_KEY.handed).exists(), "{refusal}");
    }
    assert_eq!(
        Refusal::NoPolicy.to_string(),
        "the image carries no signed PCR policy to hold it to"
    );
    assert_eq!(
        Refusal::OtherKey.to_string(),
        "it is sealed to another public key than the image's"
    );
}

#[test]
fn an_esp_that_keeps_no_key_hands_nothing_on_and_says_so_for_the_claim() {
    // A first boot: what the claim takes a key made at this boot for, and
    // only where it is said.
    let (esp, root) = (directory(), directory());
    assert_eq!(
        hand(esp.path(), root.path(), &HOST_KEY).expect("nothing"),
        Handed::Nothing
    );
    let none = root.path().join(HOST_KEY.none);
    assert_eq!(
        std::fs::read_to_string(&none).expect("there"),
        "the ESP keeps no sealed SSH host key\n"
    );
    assert_eq!(mode(&none), 0o444);
    assert!(!root.path().join(HOST_KEY.handed).exists());
    assert!(!root.path().join(HOST_KEY.refused).exists());
    assert_eq!(HOST_KEY.none, "run/atomos-init/ssh-host-key-none");
}

#[test]
fn a_file_too_large_or_unreadable_is_refused_and_said() {
    // Larger than any sealed key, by a byte.
    let (esp, root) = (directory(), directory());
    let large = vec![b'A'; LARGEST as usize + 1];
    laid(esp.path(), root.path(), &large, Some(POLICY_KEY));
    assert_eq!(
        hand(esp.path(), root.path(), &HOST_KEY).expect("refused"),
        Handed::Refused(Refusal::Large)
    );
    assert_eq!(
        Refusal::Large.to_string(),
        "it is larger than 65536 bytes, which no sealed key is"
    );
    // Where the file was read, a directory: opened, and not read.
    let (esp, root) = (directory(), directory());
    std::fs::create_dir_all(esp.path().join(HOST_KEY.sealed)).expect("a directory in its place");
    let refused = hand(esp.path(), root.path(), &HOST_KEY).expect("refused");
    assert_eq!(
        refused,
        Handed::Refused(Refusal::Unread {
            why: "Is a directory (os error 21)".to_owned()
        })
    );
    assert_eq!(
        std::fs::read_to_string(root.path().join(HOST_KEY.refused)).expect("there"),
        "it could not be read (Is a directory (os error 21))\n"
    );
    // Where the directory it lies in is a file: not opened at all.
    let (esp, root) = (directory(), directory());
    std::fs::create_dir_all(esp.path().join("EFI/atomos")).expect("made");
    std::fs::write(esp.path().join("EFI/atomos/ssh"), b"a file").expect("written");
    assert_eq!(
        hand(esp.path(), root.path(), &HOST_KEY).expect("refused"),
        Handed::Refused(Refusal::Unread {
            why: "Not a directory (os error 20)".to_owned()
        })
    );
}

#[test]
fn an_image_key_that_cannot_be_read_is_refused_and_a_root_not_written_said() {
    // The image's key a directory: read, and refused by the kernel.
    let (esp, root) = (directory(), directory());
    laid(esp.path(), root.path(), SEALED_SO, None);
    let key = root.path().join(policy::TO).join(policy::KEY);
    std::fs::create_dir_all(&key).expect("a directory in its place");
    assert_eq!(
        hand(esp.path(), root.path(), &HOST_KEY).expect("refused"),
        Handed::Refused(Refusal::PolicyUnread {
            why: "Is a directory (os error 21)".to_owned()
        })
    );
    assert_eq!(
        std::fs::read_to_string(root.path().join(HOST_KEY.refused)).expect("there"),
        "the image's PCR public key could not be read (Is a directory (os error 21))\n"
    );
    assert!(!root.path().join(HOST_KEY.handed).exists());
    // `run` a file where the directory the copy goes in belongs.
    let (esp, root) = (directory(), directory());
    laid(esp.path(), root.path(), SEALED_SO, Some(POLICY_KEY));
    std::fs::create_dir_all(root.path().join("run")).expect("made");
    std::fs::write(root.path().join("run/atomos-init"), b"a file").expect("written");
    let said =
        atomos_error::said(&hand(esp.path(), root.path(), &HOST_KEY).expect_err("unwritten"));
    assert!(
        said.starts_with(&format!(
            "writing {}",
            root.path().join(HOST_KEY.handed).display()
        )),
        "{said}"
    );
    // Its directory there, and the copy's own place a directory: refused by
    // the kernel, and nothing of it left to be opened.
    let (esp, root) = (directory(), directory());
    laid(esp.path(), root.path(), SEALED_SO, Some(POLICY_KEY));
    std::fs::create_dir_all(root.path().join(HOST_KEY.handed).join("in-the-way")).expect("made");
    assert!(hand(esp.path(), root.path(), &HOST_KEY).is_err());
    assert!(
        root.path()
            .join(HOST_KEY.handed)
            .join("in-the-way")
            .is_dir()
    );
}

/// `esp` given `credential` as `kept`'s seal, and `root` the image's PCR
/// public key.
fn laid_as(kept: &Kept, esp: &Path, root: &Path, credential: &[u8]) {
    let sealed = esp.join(kept.sealed);
    std::fs::create_dir_all(sealed.parent().expect("a directory")).expect("made");
    std::fs::write(&sealed, credential).expect("written");
    let policy = root.join(policy::TO);
    std::fs::create_dir_all(&policy).expect("made");
    std::fs::write(policy.join(policy::KEY), POLICY_KEY).expect("written");
}

#[test]
fn a_staged_passphrase_is_handed_on_and_said_staged_and_a_full_one_is_not() {
    let staged = VAULT.staged.expect("the vault is staged");
    // Staged: handed on as it was read, and said so for the keyring.
    let (esp, root) = (directory(), directory());
    let credential = STAGED;
    laid_as(&VAULT, esp.path(), root.path(), credential);
    assert_eq!(
        hand(esp.path(), root.path(), &VAULT).expect("handed"),
        Handed::Handed(Form::Staged)
    );
    assert_eq!(
        std::fs::read(root.path().join(VAULT.handed)).expect("there"),
        credential
    );
    assert_eq!(mode(&root.path().join(VAULT.handed)), 0o400);
    assert_eq!(
        std::fs::read_to_string(root.path().join(staged)).expect("said"),
        "the vault's passphrase handed on is the one staged, which this start seals again in \
         full\n"
    );
    assert_eq!(mode(&root.path().join(staged)), 0o444);
    // In full: handed on, and not said staged.
    let (esp, root) = (directory(), directory());
    laid_as(&VAULT, esp.path(), root.path(), SEALED_SO);
    assert_eq!(
        hand(esp.path(), root.path(), &VAULT).expect("handed"),
        Handed::Handed(Form::Full)
    );
    assert!(root.path().join(VAULT.handed).exists());
    assert!(!root.path().join(staged).exists());
    // None on the ESP: said, in the vault's own words.
    let (esp, root) = (directory(), directory());
    assert_eq!(
        hand(esp.path(), root.path(), &VAULT).expect("nothing"),
        Handed::Nothing
    );
    assert_eq!(
        std::fs::read_to_string(root.path().join(VAULT.none)).expect("said"),
        "the ESP keeps no sealed vault's passphrase\n"
    );
}

#[test]
fn a_staged_passphrase_not_said_staged_is_not_handed_on_either() {
    // The mark's place a directory: the copy handed on is taken back, so that
    // no staged seal is taken for the full one and never sealed again.
    let staged = VAULT.staged.expect("the vault is staged");
    let (esp, root) = (directory(), directory());
    laid_as(&VAULT, esp.path(), root.path(), STAGED);
    std::fs::create_dir_all(root.path().join(staged).join("in-the-way")).expect("made");
    let said = atomos_error::said(&hand(esp.path(), root.path(), &VAULT).expect_err("unsaid"));
    assert!(
        said.starts_with(&format!("writing {}", root.path().join(staged).display())),
        "{said}"
    );
    assert!(!root.path().join(VAULT.handed).exists());
}

/// A machine's ID, as the ESP keeps it.
const OURS: &str = "0123456789abcdef0123456789abcdef";

/// The most a test reads of a file on a volume it made itself: FAT's
/// largest, as the test knows every file there.
const WHOLE: u32 = u32::MAX;

/// An ESP of a gibibyte, alone in its file as a partition's device is,
/// keeping `files`.
fn an_esp_keeping(files: &[(&str, &[u8])]) -> (tempfile::TempDir, std::path::PathBuf) {
    use std::os::unix::fs::FileExt as _;
    const BYTES: u64 = 1 << 30;
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("esp.raw");
    let file = std::fs::File::create_new(&path).expect("made");
    file.set_len(BYTES).expect("sized");
    let files: Vec<atomos_image::fat::File<'_>> = files
        .iter()
        .map(|(path, contents)| atomos_image::fat::File { path, contents })
        .collect();
    let volume = atomos_image::fat::write(
        &files,
        (0, u32::try_from(BYTES / 512).expect("sectors")),
        atomos_image::sector::Size::Bytes512,
    )
    .expect("a volume");
    for piece in &volume.pieces {
        file.write_all_at(&piece.bytes, piece.at).expect("written");
    }
    (directory, path)
}

/// What the ESP at `path` keeps at `name`.
fn kept_at(path: &Path, name: &str) -> Option<Vec<u8>> {
    let file = std::fs::File::open(path).expect("opened");
    let bytes = file.metadata().expect("sized").len();
    atomos_init::esp::shared::Shared::open(&file, 0, bytes)
        .expect("FAT32")
        .file(name, WHOLE)
        .expect("read")
}

#[test]
fn the_full_seal_replaces_the_staged_one_on_every_esp_of_the_boot_set_and_on_no_other() {
    use atomos_init::esp::ID_FILE;
    let id = format!("{OURS}\n");
    // An ESP of the boot set keeping the seal Setup staged: given the full
    // one, in its place, and read back from the disk.
    let (_kept, staged) = an_esp_keeping(&[(ID_FILE, id.as_bytes()), (VAULT.sealed, STAGED)]);
    assert_eq!(
        spread_onto(&staged, &VAULT, (OURS, SEALED_SO)).expect("put"),
        Spread::Replaced
    );
    assert_eq!(kept_at(&staged, VAULT.sealed).as_deref(), Some(SEALED_SO));
    assert_eq!(kept_at(&staged, ID_FILE).as_deref(), Some(id.as_bytes()));
    // Once there, nothing is written again.
    assert_eq!(
        spread_onto(&staged, &VAULT, (OURS, SEALED_SO)).expect("read"),
        Spread::Alike
    );
    // One of the boot set keeping none -- a disk added to the set -- is
    // given it as well.
    let (_kept, none) = an_esp_keeping(&[(ID_FILE, id.as_bytes())]);
    assert_eq!(
        spread_onto(&none, &VAULT, (OURS, SEALED_SO)).expect("put"),
        Spread::Replaced
    );
    assert_eq!(kept_at(&none, VAULT.sealed).as_deref(), Some(SEALED_SO));
    // Another machine's ESP, and another system's, keeping no ID or one that
    // is no machine ID, are left as they are.
    for theirs in [
        &[
            (ID_FILE, &b"fedcba9876543210fedcba9876543210\n"[..]),
            (VAULT.sealed, STAGED),
        ][..],
        &[(ID_FILE, &b"not an id\n"[..])][..],
        &[("EFI/BOOT/BOOTX64.EFI", &b"another system's loader"[..])][..],
    ] {
        let (_kept, other) = an_esp_keeping(theirs);
        let before = front(&other);
        assert_eq!(
            spread_onto(&other, &VAULT, (OURS, SEALED_SO)).expect("read"),
            Spread::Another
        );
        assert!(front(&other) == before, "{theirs:?}");
    }
}

#[test]
fn an_esp_that_cannot_be_opened_or_is_no_fat32_is_said_and_left() {
    let directory = directory();
    let missing = directory.path().join("missing");
    assert!(matches!(
        spread_onto(&missing, &VAULT, (OURS, SEALED_SO)),
        Err(atomos_init::esp::shared::Error::Io(_))
    ));
    let zeros = directory.path().join("zeros");
    std::fs::write(&zeros, vec![0u8; 1 << 16]).expect("written");
    assert!(matches!(
        spread_onto(&zeros, &VAULT, (OURS, SEALED_SO)),
        Err(atomos_init::esp::shared::Error::NotFat32)
    ));
}

/// What becomes of a file's chain in [`entry_changed`].
#[derive(Clone, Copy)]
enum Chain {
    /// As the writer left it.
    Kept,
    /// Its first cluster's entry in the table naming that cluster again.
    Looped,
    /// None: the entry's first cluster nought, as only an empty file's is.
    Cut,
}

/// The directory entry of the eleven characters `name` on the ESP at
/// `path` made to say `size` bytes, its chain made `chain`.
fn entry_changed(path: &Path, name: &[u8; 11], size: u32, chain: Chain) {
    use std::os::unix::fs::FileExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("opened");
    let mut head = vec![0u8; 64 << 20];
    file.read_exact_at(&mut head, 0).expect("read");
    let at = head
        .as_chunks::<32>()
        .0
        .iter()
        .position(|entry| &entry[..11] == name)
        .expect("the entry is there")
        * 32;
    head[at + 28..at + 32].copy_from_slice(&size.to_le_bytes());
    file.write_all_at(&head[at + 28..at + 32], at as u64 + 28)
        .expect("written");
    let first = u32::from(u16::from_le_bytes([head[at + 20], head[at + 21]])) << 16
        | u32::from(u16::from_le_bytes([head[at + 26], head[at + 27]]));
    let table_at = u64::from(u16::from_le_bytes([head[14], head[15]])) * 512;
    match chain {
        Chain::Kept => {}
        Chain::Looped => file
            .write_all_at(&first.to_le_bytes(), table_at + u64::from(first) * 4)
            .expect("written"),
        Chain::Cut => {
            for field in [at + 20, at + 26] {
                file.write_all_at(&[0, 0], field as u64).expect("written");
            }
        }
    }
}

/// The front of the ESP at `path`: its tables and its directories, which
/// every file put on it changes.
fn front(path: &Path) -> Vec<u8> {
    use std::os::unix::fs::FileExt as _;
    let mut front = vec![0u8; 64 << 20];
    std::fs::File::open(path)
        .expect("opened")
        .read_exact_at(&mut front, 0)
        .expect("read");
    front
}

#[test]
fn another_esp_s_id_and_seal_are_read_no_further_than_their_bounds() {
    // Boundary values of the two bounds PID 1 reads another ESP with
    // (decision 0258), held to FAT's specification -- a file is as large
    // as its directory entry's 32-bit size says, its clusters the first of
    // its chain that size takes -- and to the bounds named beside each
    // file's format: a machine ID's 32 characters and newline, and the
    // largest sealed key. Each case is one a read without the bound
    // answers otherwise.
    use atomos_init::esp::{ID_FILE, ID_LONGEST};
    // Written in capitals, so that atomos's writer gives each its
    // eight-and-three name alone, the entry found by; read in whichever
    // case, as FAT finds a name.
    const ID_PATH: &str = "EFI/ATOMOS/MACHINE.ID";
    const SEAL_PATH: &str = "EFI/ATOMOS/VAULT/VAULT.TPM";
    const ID_ENTRY: &[u8; 11] = b"MACHINE ID ";
    const SEAL_ENTRY: &[u8; 11] = b"VAULT   TPM";
    assert!(ID_PATH.eq_ignore_ascii_case(ID_FILE) && SEAL_PATH.eq_ignore_ascii_case(VAULT.sealed));
    let id = format!("{OURS}\n");
    assert_eq!(id.len(), ID_LONGEST as usize, "the bound is the format's");
    let spread = |seal: &[u8], changed: &dyn Fn(&Path), full: &[u8]| {
        let (kept, esp) = an_esp_keeping(&[(ID_PATH, id.as_bytes()), (SEAL_PATH, seal)]);
        changed(&esp);
        let before = front(&esp);
        let spread = spread_onto(&esp, &VAULT, (OURS, full));
        let unchanged = front(&esp) == before;
        (kept, esp, spread, unchanged)
    };
    let nothing = |_: &Path| {};
    // An ID whose entry says a byte above its bound, or four gibibytes,
    // over no chain or its one cluster: refused unread -- where a read
    // without the bound finds a chain shorter than its file -- and the ESP
    // another's, left as it was.
    for (size, chain) in [(ID_LONGEST + 1, Chain::Cut), (u32::MAX, Chain::Kept)] {
        let (_kept, _esp, result, unchanged) = spread(
            STAGED,
            &|esp| entry_changed(esp, ID_ENTRY, size, chain),
            SEALED_SO,
        );
        assert_eq!(result.expect("read"), Spread::Another, "{size}");
        assert!(unchanged, "{size}");
    }
    // At its bound over no chain to hold it: read, and damaged -- said,
    // and the ESP left.
    let (_kept, _esp, result, unchanged) = spread(
        STAGED,
        &|esp| entry_changed(esp, ID_ENTRY, ID_LONGEST, Chain::Cut),
        SEALED_SO,
    );
    let error = result.expect_err("no chain");
    assert!(
        error.to_string().contains("longer than its chain"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(unchanged);
    // Its cluster naming itself as the next lies past what its size takes,
    // and is never walked: the ESP is this machine's.
    let (_kept, esp, result, _) = spread(
        STAGED,
        &|esp| entry_changed(esp, ID_ENTRY, ID_LONGEST, Chain::Looped),
        SEALED_SO,
    );
    assert_eq!(result.expect("put"), Spread::Replaced);
    assert_eq!(kept_at(&esp, VAULT.sealed).as_deref(), Some(SEALED_SO));
    // A seal at its bound is read whole, and the one there already is left;
    // a byte above it, the same seal is no sealed key -- unread, and put
    // there again.
    for (bytes, then) in [
        (LARGEST as usize, Spread::Alike),
        (LARGEST as usize + 1, Spread::Replaced),
    ] {
        let seal = vec![0x5A; bytes];
        let (_kept, esp, result, unchanged) = spread(&seal, &nothing, &seal);
        assert_eq!(result.expect("spread"), then, "{bytes}");
        assert_eq!(unchanged, then == Spread::Alike, "{bytes}");
        assert_eq!(kept_at(&esp, VAULT.sealed), Some(seal), "{bytes}");
    }
    // One whose entry says four gibibytes over a short chain: unread, and
    // replaced.
    let (_kept, esp, result, _) = spread(
        STAGED,
        &|esp| entry_changed(esp, SEAL_ENTRY, u32::MAX, Chain::Kept),
        SEALED_SO,
    );
    assert_eq!(result.expect("put"), Spread::Replaced);
    assert_eq!(kept_at(&esp, VAULT.sealed).as_deref(), Some(SEALED_SO));
    // A seal within its bound whose chain comes back on itself among the
    // clusters its size takes is damaged: said, and the ESP left.
    let largest = vec![0x5A; LARGEST as usize];
    let (_kept, _esp, result, unchanged) = spread(
        &largest,
        &|esp| entry_changed(esp, SEAL_ENTRY, LARGEST, Chain::Looped),
        SEALED_SO,
    );
    let error = result.expect_err("a loop");
    assert!(
        error.to_string().contains("comes back on itself"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(unchanged);
}
