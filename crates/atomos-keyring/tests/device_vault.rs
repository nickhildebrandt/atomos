// SPDX-License-Identifier: Apache-2.0

//! The device vault and the two sockets that give and keep its
//! entries (decision 0033), and the early unit's, which gives the early key
//! and the passphrase it was opened with (Q-399), held to what they say over
//! real sockets: systemd's
//! way of asking for a credential -- its end named for the unit -- and a unit
//! handing something over. Who asks is the test itself: the kernel's word on
//! the other end is what the keyring checks, and here that is this process, as
//! its own user, in whichever unit the test tells the keyring the kernel says
//! it is in.

mod cut;
#[path = "common/device.rs"]
mod device;
mod holding;
mod issuing;
mod made;
mod model;
mod standing;

use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, mpsc};

use atomos_cryptography::certificate::{self, Certificate};
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::password::Cost;
use atomos_cryptography::tls::Uninterrupted;
use atomos_journal::message::keyring::{
    KEYRING_CREDENTIAL_GIVEN, KEYRING_CREDENTIAL_NOT_GIVEN, KEYRING_DEVICE_VAULT_LOST,
    KEYRING_DEVICE_VAULT_MADE, KEYRING_DEVICE_VAULT_NOT_KNOWN, KEYRING_DEVICE_VAULT_NOT_MADE,
    KEYRING_DEVICE_VAULT_NOT_OPEN, KEYRING_DEVICE_VAULT_WRITE_UNFINISHED, KEYRING_EARLY_GIVEN,
    KEYRING_EARLY_NOT_ASKED_FOR, KEYRING_ENTRY_NOT_KEPT, KEYRING_INTERMEDIATE_ISSUED,
    KEYRING_INTERMEDIATE_NOT_ISSUED, KEYRING_PAIR_CERTIFICATE_FROM_BEFORE,
    KEYRING_PAIR_CERTIFICATE_NONE, KEYRING_PAIR_CERTIFICATE_NOT_KEPT,
};
use atomos_journal::{Priority, Recorded, Recording, Said, Sending};
use atomos_keyring::credentials::Table;
use atomos_keyring::decided;
use atomos_keyring::device_vault::{self, Failure, Kept, Place, Refusal};
use atomos_keyring::early::{self, Giving};
use atomos_keyring::give::{self, Giver};
use atomos_keyring::issue::{self, Issued};
use atomos_keyring::keep::{self, Keeper};
use atomos_keyring::periods::Periods;
use atomos_secret::{Buffer, SecretBox};
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;
use atomos_vault::{DeviceVault, DeviceVaultKey, EarlyKey, UNLOCK_KEY, UnlockKey, Vault};

use crate::device::{asked_as_systemd, connected_as_systemd, random_part};
use crate::holding::holds_exactly;
use crate::made::{BEGUN_AT, anchor_at, anchor_beside, kept_open, opened_or_made};
use crate::standing::{a_vault, directory, processes, socket_in};

/// The device vault refused for `refusal`, its anchor never asked.
fn kept_refused(refusal: Refusal, marks: Option<PathBuf>) -> Kept {
    Kept::refused(refusal, marks, anchor_beside(&Place::Memory))
}

/// The vault entry of the issuing intermediate of the machine `gw-a`.
const ISSUING: &str = "ca_issuing_gw-a";

/// The project's CA root of `office.example.com`, made at `made`, and the
/// issuing intermediate it issued the machine `gw-a` then, put in `vault`
/// as the build carries it in that machine's (Q-485): the root's key
/// nowhere in it.
fn issuing_in(vault: &mut Vault, made: std::time::SystemTime) -> atomos_pki::authority::Root {
    let root =
        atomos_pki::authority::Root::made("office", "office.example.com", made).expect("a root");
    let issuing = root.issuing(made).expect("issued");
    vault.put(ISSUING, &issuing.entry()).expect("put");
    root
}

/// A router pair's authority for the pair `gw`, made at `made`, put in
/// `vault` under its entry as both members' builds carry it.
fn pair_in(vault: &mut Vault, made: std::time::SystemTime) -> atomos_pki::authority::PairAuthority {
    let pair =
        atomos_pki::authority::PairAuthority::made("office", "gw", "office.example.com", made)
            .expect("a root");
    vault
        .put("pair_gw", &pair.entry().expect("written"))
        .expect("put");
    pair
}

/// The table the tests ask by.
fn table() -> Table {
    let mut table = Table::default();
    table
        .read(
            "test",
            "give\tssh.service\tssh_host_ed25519_key\tssh_host_ed25519_key\n\
             give\tssh.service\ttoken\tapi_token\n\
             keep\tkeeper.service\tssh_host_ed25519_key\n\
             keep\tkeeper.service\tapi_token\n",
        )
        .expect("a table");
    table
}

/// The unit the table lets keep, which the test stands for.
const KEEPER: &str = "keeper.service";

/// Verifies: D-20261225-0413-3, REQ-VAULT-343. Technique: state transition, made at the start
/// that created the pool, then opened. Oracle: specification (decision 0033
/// as amended 2026-12-27).
#[test]
fn the_start_that_creates_the_pool_makes_the_device_vault_and_later_starts_open_it() {
    use atomos_journal::Priority;

    let temporary = directory("first-boot");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let marks = at.join("marks");
    let vault = a_vault();
    let (mut kept, said) = opened_or_made(
        Place::File(file.clone()),
        vault.device_vault_key().expect("a key"),
        &vault,
        Some(marks.clone()),
    )
    .expect("made");
    assert!(file.exists() && kept.is_empty() && marks.is_dir());
    // Made, and said at info: the one start that makes it (decision 0033
    // as amended 2026-12-27).
    assert_eq!(
        said,
        [(
            Priority::Info,
            &KEYRING_DEVICE_VAULT_MADE,
            format!(
                "the device vault at {} is made, empty: its pool's record holds it planned and \
                 not yet made, which the pool's creation records, so this is the one start that \
                 makes it (decision 0033)",
                file.display()
            )
        )]
    );
    kept.keep(&[("ssh_host_ed25519_key", &Buffer::from(&b"the host key"[..]))])
        .expect("kept");
    assert!(marks.join("ssh_host_ed25519_key").exists());

    // The next boot, with marks made afresh.
    std::fs::remove_dir_all(&marks).expect("marks gone");
    let (again, said) = opened_or_made(
        Place::File(file.clone()),
        vault.device_vault_key().expect("a key"),
        &vault,
        Some(marks.clone()),
    )
    .expect("opened");
    // Opened, not made: nothing to say.
    assert_eq!(said, []);
    assert_eq!((again.len(), again.is_empty()), (1, false));
    assert_eq!(
        again
            .get("ssh_host_ed25519_key")
            .expect("held")
            .expose_secret(),
        b"the host key"
    );
    assert!(marks.join("ssh_host_ed25519_key").exists());

    // Another unlock key -- another device's, another vault's -- does not
    // read it, and says so.
    let other = a_vault();
    let refused = opened_or_made(
        Place::File(file),
        other.device_vault_key().expect("a key"),
        &other,
        None,
    )
    .expect_err("refused");
    assert!(
        atomos_error::said(&refused).contains("another one made it"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Verifies: REQ-VAULT-54, REQ-VAULT-343. Technique: state transition,
/// partition. Oracle: specification (decision 0033 as amended 2026-12-25:
/// a file under any other first line is refused at that line, and the
/// keyring makes no device vault over it). From the state "a file is there
/// whose first line is not the device vault's", opening refuses, names the
/// file and its first line, and leaves the file as it was: a device vault is
/// made only where there is no file, never over one that does not read.
#[test]
fn a_file_under_another_first_line_is_refused_and_left_as_it_is() {
    let temporary = directory("another-first-line");
    let file = temporary.path().join(device_vault::FILE);
    let vault = a_vault();
    // The file a device vault would be, once with the line a machine's vault
    // starts with and once with a line this atomos wrote before the rename,
    // each followed by what a device vault holds.
    let made = DeviceVault::create(vault.device_vault_key().expect("a key"))
        .expect("made")
        .anchored_at(BEGUN_AT + 1)
        .with_entries([("ssh_host_ed25519_key", &Buffer::from(&b"the host key"[..]))])
        .expect("put");
    let written = made.written().expect("written");
    let (_, rest) = written.split_once('\n').expect("a first line");
    for first in ["atomos vault", "atomos runtime vault"] {
        let bytes = format!("{first}\n{rest}");
        std::fs::write(&file, &bytes).expect("written");
        let refused = opened_or_made(
            Place::File(file.clone()),
            vault.device_vault_key().expect("a key"),
            &vault,
            None,
        )
        .expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            matches!(&refused, device_vault::Failure::Vault { path, .. } if *path == file),
            "{said}"
        );
        assert!(
            said.contains("the first line is not \"atomos device vault\""),
            "{said}"
        );
        assert_eq!(
            std::fs::read_to_string(&file).expect("still there"),
            bytes,
            "{first}: the file was written over"
        );
    }
    // The file as it was written opens, so what refused is the line alone:
    // anchored one above the begin, under its anchor as its making begun it.
    std::fs::write(&file, &written).expect("written");
    std::fs::write(anchor_at(&file), format!("begun {BEGUN_AT}")).expect("begun");
    let opened = opened_or_made(
        Place::File(file),
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("opened")
    .0;
    assert!(opened.holds("ssh_host_ed25519_key"));
}

/// How a write of the device vault is made to fail, in the test's own
/// directory and the way the system fails it, the keyring's own code
/// unchanged: the directory of its file made one the test cannot write in,
/// so that no new content is made beside the file, unnamed or named, and
/// none takes its name. A full pool is `tests/full.rs`'s, in a file system
/// of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    Unwritable,
}

impl Fault {
    /// Puts the fault in front of writes of the device vault at `file`.
    fn injected(self, file: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        let Self::Unwritable = self;
        let directory = file.parent().expect("its directory");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes its own vault's directory to provoke a refusal"
        )]
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o500))
            .expect("its directory unwritable");
    }

    /// Takes it away again.
    fn lifted(self, file: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        let Self::Unwritable = self;
        let directory = file.parent().expect("its directory");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own vault's directory again"
        )]
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
            .expect("its directory writable again");
    }
}

#[test]
fn a_write_that_fails_leaves_the_held_state_and_the_file_as_they_were() {
    // State transition (decision 0033: kept on the pool before it answers;
    // Q-643, the vault's keys): from a device vault holding one entry, a
    // keep whose write fails -- of a new name and of the name held, its
    // file's directory one it cannot write in -- leaves what is held, and
    // the file byte for byte, as before, and says the file; the same keep
    // once the fault is gone moves both to the next state.
    use std::collections::BTreeMap;

    let vault = a_vault();
    let secret = |text: &[u8]| Buffer::from(text);
    for fault in [Fault::Unwritable] {
        for name in ["ssh_host_ed25519_key", "peer_member"] {
            let temporary = directory("unwritten");
            let file = temporary.path().join(device_vault::FILE);
            let marks = temporary.path().join("marks");
            let open = || {
                opened_or_made(
                    Place::File(file.clone()),
                    vault.device_vault_key().expect("a key"),
                    &vault,
                    Some(marks.clone()),
                )
                .expect("opened")
                .0
            };
            let mut kept = open();
            kept.keep(&[("ssh_host_ed25519_key", &secret(b"the first key"))])
                .expect("kept");
            let mut model =
                BTreeMap::from([("ssh_host_ed25519_key".to_owned(), b"the first key".to_vec())]);
            let before = std::fs::read(&file).expect("the file");

            fault.injected(&file);
            let refused = kept
                .keep(&[(name, &secret(b"the next key"))])
                .expect_err("not written");
            assert!(
                matches!(&refused, device_vault::Failure::File { path, .. } if *path == file),
                "{fault:?} {name}: {}",
                atomos_error::said(&refused)
            );
            assert!(holds_exactly(&kept, &model), "{fault:?} {name}: {kept:?}");
            assert_eq!(
                std::fs::read(&file).expect("the file"),
                before,
                "{fault:?} {name}"
            );
            assert!(holds_exactly(&open(), &model), "{fault:?} {name}");
            assert!(
                marks.join("ssh_host_ed25519_key").exists(),
                "{fault:?} {name}: the mark of what is held"
            );
            assert_eq!(
                marks.join(name).exists(),
                name == "ssh_host_ed25519_key",
                "{fault:?} {name}: a mark follows what is written"
            );

            fault.lifted(&file);
            kept.keep(&[(name, &secret(b"the next key"))])
                .expect("kept");
            model.insert(name.to_owned(), b"the next key".to_vec());
            assert!(holds_exactly(&kept, &model), "{fault:?} {name}");
            assert!(holds_exactly(&open(), &model), "{fault:?} {name}");
            assert!(marks.join(name).exists(), "{fault:?} {name}");
        }
    }
}

#[test]
fn what_is_kept_together_is_kept_whole_or_not_at_all() {
    // Partition of a keep of several entries (decision 0128: a pair
    // member's certificate, key and authority kept as one set): one name no
    // entry can have refuses the lot, before anything is written, in memory
    // and in a file alike.
    use std::collections::BTreeMap;

    let vault = a_vault();
    let secret = |text: &[u8]| Buffer::from(text);
    let temporary = directory("together");
    let file = temporary.path().join(device_vault::FILE);
    for place in [Place::Memory, Place::File(file.clone())] {
        let mut kept = opened_or_made(
            place,
            vault.device_vault_key().expect("a key"),
            &vault,
            None,
        )
        .expect("opened")
        .0;
        kept.keep(&[("peer_key", &secret(b"the first key"))])
            .expect("kept");
        let written = std::fs::read(&file).ok();
        let refused = kept
            .keep(&[
                ("peer_certificate", &secret(b"a certificate")),
                ("peer_key", &secret(b"the second key")),
                ("no/name", &secret(b"an authority")),
            ])
            .expect_err("refused");
        assert!(
            matches!(&refused, device_vault::Failure::Vault { .. }),
            "{}",
            atomos_error::said(&refused)
        );
        let model = BTreeMap::from([("peer_key".to_owned(), b"the first key".to_vec())]);
        assert!(holds_exactly(&kept, &model), "{kept:?}");
        assert_eq!(std::fs::read(&file).ok(), written);
    }
}

#[test]
fn what_is_kept_with_its_mark_left_undone_is_answered_kept_and_said() {
    // Partition of a keep's failures (decision 0033): one after the file
    // holds the entry -- its mark not made, the marks' place a file -- is
    // no refusal: the unit hand over is answered `kept`, the entry is held
    // and on the pool, and a router pair member's certificate kept so is
    // said as kept, the mark named.
    use atomos_journal::Priority;

    let temporary = directory("unmarked");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let marks = at.join("marks");
    let mut vault = a_vault();
    let now = std::time::SystemTime::now();
    pair_in(&mut vault, now);
    let vault = Arc::new(vault);
    // Opened with its marks where none can be made, its file made; what is
    // on the pool read back without marks.
    let open = |marks: Option<PathBuf>| {
        opened_or_made(
            Place::File(file.clone()),
            vault.device_vault_key().expect("a key"),
            &vault,
            marks,
        )
        .expect("opened")
        .0
    };
    let kept = Arc::new(Mutex::new(open(Some(marks.clone()))));
    // The marks' directory made as it opened, a file in its place since.
    std::fs::remove_dir(&marks).expect("the marks' directory, empty");
    std::fs::write(&marks, b"").expect("a file where the marks are");

    let directory = std::fs::File::open(at).expect("the directory opened");
    let socket = socket_in(&directory, "keep");
    let listener = UnixListener::bind(&socket).expect("bound");
    let keeper = Keeper {
        patience: keep::PATIENCE,
        table: table(),
        vault: Arc::clone(&vault),
        kept: Arc::clone(&kept),
        processes: processes(&at.join("processes"), Some(KEEPER)),
    };
    std::thread::spawn(move || keep::serve(&listener, &keeper, &mut Recording::default()));
    assert_eq!(
        keep::hand_over(&socket, "ssh_host_ed25519_key", b"the host key")
            .expect("the keyring answered"),
        Ok(())
    );
    assert!(
        kept.lock()
            .expect("not poisoned")
            .holds("ssh_host_ed25519_key")
    );
    assert!(open(None).holds("ssh_host_ed25519_key"));

    let mut pair_table = Table::default();
    pair_table
        .read(
            "kea-lan",
            "peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    let certificate = issue::kept_as(
        pair_table
            .given("atomos-kea@lan.service", "failover.pem")
            .expect("given"),
    );
    let (_, said) = issuing::issued_or_kept(
        &pair_table,
        &vault,
        &mut kept.lock().expect("not poisoned"),
        now,
        Periods::Short,
    );
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Warning);
    assert_eq!(said[0].1, &KEYRING_DEVICE_VAULT_WRITE_UNFINISHED);
    assert!(
        said[0].2.starts_with(&format!(
            "atomos-kea@lan.service's certificate for its router pair was issued and kept: \
             {certificate} is kept, and its mark at "
        )),
        "{said:?}"
    );
    assert!(open(None).holds(&certificate));
}

#[test]
fn what_cannot_be_kept_is_refused_and_says_why() {
    use std::io::{Read as _, Write as _};

    let temporary = directory("keep-refused");
    let at = temporary.path();
    let open = std::fs::File::open(at).expect("the directory opened");
    let pool = at.join("pool");
    std::fs::create_dir_all(&pool).expect("a pool");
    let vault = Arc::new(a_vault());
    let kept = Arc::new(Mutex::new(
        opened_or_made(
            Place::File(pool.join(device_vault::FILE)),
            vault.device_vault_key().expect("a key"),
            &vault,
            None,
        )
        .expect("a device vault")
        .0,
    ));
    let (sender, heard) = mpsc::channel::<Recorded>();
    let serving = |name: &str, unit: Option<&str>| {
        let socket = socket_in(&open, name);
        let listener = UnixListener::bind(&socket).expect("bound");
        let keeper = Keeper {
            patience: keep::PATIENCE,
            table: table(),
            vault: Arc::clone(&vault),
            kept: Arc::clone(&kept),
            processes: processes(&at.join(format!("{name}-processes")), unit),
        };
        let mut journal = Sending(sender.clone());
        std::thread::spawn(move || keep::serve(&listener, &keeper, &mut journal));
        socket
    };
    // What the keyring answers a request as written, not as `hand_over`
    // writes one.
    let answered = |socket: &Path, request: &[u8]| {
        let stream = UnixStream::connect(socket).expect("connected");
        let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
        stream.write_all(request).expect("written");
        stream
            .get_ref()
            .shutdown(std::net::Shutdown::Write)
            .expect("all written");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).expect("an answer");
        answer
    };

    // No line with a name, or one that is no text: refused.
    let keeping = serving("keep", Some(KEEPER));
    let answer = answered(&keeping, b"ssh_host_ed25519_key");
    assert!(
        answer.starts_with("refused: ") && answer.contains("handed over no name"),
        "{answer}"
    );
    let answer = answered(&keeping, b"\xff\xfe\nthe host key");
    assert!(answer.contains("a name that is no text"), "{answer}");
    // From a process in no unit: refused before anything it hands over is
    // read -- so asked with nothing, which leaves nothing unread to reset
    // the connection before the answer.
    // The process is said by the number it had while it was judged.
    let nowhere = serving("nowhere", None);
    let answer = answered(&nowhere, b"");
    assert_eq!(
        answer,
        format!(
            "refused: process {} of user {} asked, and is in no unit of the system's manager\n",
            std::process::id(),
            atomos_syscall::process::getuid().as_raw()
        )
    );

    // The pool gone from under its file: not kept, and not held in memory
    // as though it were.
    std::fs::remove_dir_all(&pool).expect("gone");
    let refused = keep::hand_over(&keeping, "ssh_host_ed25519_key", b"the host key")
        .expect("the keyring answered")
        .expect_err("refused")
        .to_string();
    assert!(refused.contains("the device vault at"), "{refused}");
    assert!(
        !kept
            .lock()
            .expect("not poisoned")
            .holds("ssh_host_ed25519_key")
    );
    // Each refusal said as a warning, before the answer: never as kept.
    let said = Recording {
        entries: heard.try_iter().collect(),
    };
    assert_eq!(said.said(), [KEYRING_ENTRY_NOT_KEPT.id; 4], "{said:?}");
    assert!(
        said.entries
            .iter()
            .all(|entry| entry.priority == Priority::Warning && !entry.audit)
    );
}

#[test]
fn a_name_in_both_halves_is_refused_when_the_machine_starts() {
    let temporary = directory("both-halves");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let vault = a_vault();
    let device_vault = DeviceVault::create(vault.device_vault_key().expect("a key"))
        .expect("a vault")
        .anchored_at(BEGUN_AT + 1)
        .with_entries([("api_token", &Buffer::from(&b"kept"[..]))])
        .expect("put");
    std::fs::write(&file, device_vault.written().expect("written")).expect("written");
    std::fs::write(anchor_at(&file), format!("begun {BEGUN_AT}")).expect("begun");
    let refused = opened_or_made(
        Place::File(file),
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect_err("refused");
    assert!(
        refused.to_string().starts_with("api_token is both in"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Asserts that `said` holds what ssh.service was given and refused: each
/// credential given said as an audit record naming the unit and the
/// credential, each refused as a warning.
fn given_and_refused(said: &Recording) {
    assert_eq!(
        said.said(),
        [
            KEYRING_CREDENTIAL_GIVEN.id,
            KEYRING_CREDENTIAL_GIVEN.id,
            KEYRING_CREDENTIAL_NOT_GIVEN.id,
            KEYRING_CREDENTIAL_NOT_GIVEN.id,
            KEYRING_CREDENTIAL_NOT_GIVEN.id,
            KEYRING_CREDENTIAL_NOT_GIVEN.id
        ],
        "{said:?}"
    );
    for (given, credential) in said
        .of(&KEYRING_CREDENTIAL_GIVEN)
        .into_iter()
        .zip(["ssh_host_ed25519_key", "token"])
    {
        assert!(given.audit && given.priority == Priority::Info, "{given:?}");
        assert!(
            given.text.contains("ssh.service") && given.text.contains(credential),
            "{given:?}"
        );
    }
    for refused in said.of(&KEYRING_CREDENTIAL_NOT_GIVEN) {
        assert!(!refused.audit && refused.priority == Priority::Warning);
    }
}

#[test]
fn systemd_is_given_a_unit_s_credential_and_nobody_else_is() {
    let temporary = directory("give");
    let open = std::fs::File::open(temporary.path()).expect("the directory opened");
    let socket = socket_in(&open, "give");
    let vault = Arc::new(a_vault());
    let mut kept = opened_or_made(
        Place::Memory,
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("a device vault")
    .0;
    kept.keep(&[("ssh_host_ed25519_key", &Buffer::from(&b"the host key"[..]))])
        .expect("kept");
    let kept = Arc::new(Mutex::new(kept));
    let me = atomos_syscall::process::getuid().as_raw();
    let (sender, heard) = mpsc::channel::<Recorded>();
    let giving = |user: u32, unit: Option<&str>| {
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).expect("bound");
        // Besides what the others are given: an entry in neither half of
        // the vault, and a server's certificate, which nothing issued here.
        let mut table = table();
        table
            .read(
                "give",
                "give\tssh.service\tgone\tno_such_entry\n\
                 issue\tssh.service\tnts.pem\tnts.key\tca_issuing_gw\tgw.office.example.com\n",
            )
            .expect("a table");
        let processes = processes(
            &temporary
                .path()
                .join(format!("{user}-{}", unit.unwrap_or("none"))),
            unit,
        );
        let giver = Giver {
            table,
            vault: Arc::clone(&vault),
            kept: Arc::clone(&kept),
            issued: Arc::new(RwLock::new(Issued::default())),
            user,
            processes: processes.clone(),
        };
        let mut journal = Sending(sender.clone());
        std::thread::spawn(move || give::serve(&listener, &giver, &mut journal));
        processes
    };

    // Asked from within ssh.service, as systemd asks for it.
    giving(me, Some("ssh.service"));
    // From the device vault, and from the vault the image carries.
    assert_eq!(
        asked_as_systemd(&socket, "ssh.service", "ssh_host_ed25519_key"),
        b"the host key"
    );
    assert_eq!(
        asked_as_systemd(&socket, "ssh.service", "token"),
        b"the token"
    );
    // Another credential, which the table does not give: nothing.
    assert_eq!(asked_as_systemd(&socket, "ssh.service", "other"), b"");
    // One it gives from an entry in neither half of the vault, and a
    // server's certificate the keyring did not issue: nothing either, never
    // something in their place.
    assert_eq!(asked_as_systemd(&socket, "ssh.service", "gone"), b"");
    assert_eq!(asked_as_systemd(&socket, "ssh.service", "nts.pem"), b"");
    assert_eq!(asked_as_systemd(&socket, "ssh.service", "nts.key"), b"");
    // Each said before the connection ends.
    given_and_refused(&Recording {
        entries: heard.try_iter().collect(),
    });

    // A unit the table gives nothing, asking from within itself: nothing --
    // and naming its end for ssh.service, nothing either: the name is the
    // asker's to choose, the unit it is in is not.
    giving(me, Some("evil.service"));
    assert_eq!(
        asked_as_systemd(&socket, "evil.service", "ssh_host_ed25519_key"),
        b""
    );
    assert_eq!(
        asked_as_systemd(&socket, "ssh.service", "ssh_host_ed25519_key"),
        b""
    );

    // From a process in no unit, or as another user than systemd sets a
    // unit's credentials up as, the same name gets nothing.
    giving(me, None);
    assert_eq!(
        asked_as_systemd(&socket, "ssh.service", "ssh_host_ed25519_key"),
        b""
    );
    giving(me.wrapping_add(1), Some("ssh.service"));
    assert_eq!(
        asked_as_systemd(&socket, "ssh.service", "ssh_host_ed25519_key"),
        b""
    );

    // A unit gone before its credential is written costs nobody else
    // theirs: the next is given its own. The keyring is held at who asks
    // -- its read of the asker's group waits on a named pipe -- until the
    // asker has closed its end, so that the write is refused every time.
    let processes = giving(me, Some("ssh.service"));
    let group = held_at_the_group(&processes);
    drop(connected_as_systemd(&socket, "ssh.service", "token"));
    released(&group, "/system.slice/ssh.service");
    assert_eq!(
        asked_as_systemd(&socket, "ssh.service", "token"),
        b"the token"
    );
}

/// The variable that makes this test binary a run that connects to the
/// keyring and hands its connection over (`atomos_testkit::peers`).
const HANDING: &str = "ATOMOS_KEYRING_DEVICE_VAULT_HANDING";

/// The test that is the run's part.
const HANDING_TEST: &str = "a_run_connects_and_hands_its_connection_over_where_its_variable_says";

/// The run's part: connect as its variable says, hand the connection over,
/// and end.
#[test]
fn a_run_connects_and_hands_its_connection_over_where_its_variable_says() {
    atomos_testkit::peers::hand_over_where_asked(HANDING);
}

/// Holds the keyring at who asks: this process's `cgroup` file under
/// `processes` made a named pipe, which the keyring's read of it waits on
/// until [`released`] writes the group into it. The pipe.
fn held_at_the_group(processes: &Path) -> PathBuf {
    let group = processes
        .join(std::process::id().to_string())
        .join("cgroup");
    std::fs::remove_file(&group).expect("the file it was");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        &group,
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("a named pipe");
    group
}

/// The keyring held at `pipe` let go, the asker in the control group
/// `group`: written once the keyring opens the pipe to read it -- within
/// [`Timeout::Answer`], or the test fails, never waits on --, and the pipe
/// a file again.
fn released(pipe: &Path, group: &str) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    // Opened for writing without waiting: refused (`ENXIO`) until the
    // keyring opens it for reading.
    let mut writer = loop {
        match std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(
                i32::try_from(atomos_syscall::fs::OFlags::NONBLOCK.bits()).expect("a flag"),
            )
            .open(pipe)
        {
            Ok(writer) => break writer,
            // `ENXIO` (fifo(7)): nobody has it open for reading yet.
            Err(error) if Errno::from_io_error(&error) == Some(Errno::NXIO) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the keyring never read who asks"
                );
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): the keyring's open of the fifo for reading, the open for writing retried every 2 ms on ENXIO; the event it should wait on instead: a blocking open for writing, which returns as the reader opens, on a thread joined within the bound"
                )]
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    };
    std::io::Write::write_all(&mut writer, format!("0::{group}\n").as_bytes())
        .expect("written to the keyring");
    drop(writer);
    std::fs::remove_file(pipe).expect("the pipe removed");
    std::fs::write(pipe, format!("0::{group}\n")).expect("a file again");
}

/// A shallow directory of the test's own (§5d rule 31): a run reaches its
/// sockets by name, which a deep directory could make longer than an
/// address holds (`sun_path`, 108 bytes).
fn short() -> atomos_testkit::shallow::Directory {
    atomos_testkit::shallow::directory("keyring")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

// Requirement: a unit's credential goes to that unit's process alone,
// named by the kernel, never by a number another process may hold by then
// (Q-128, rulebook R22.35, decision 0216 amended 2026-12-22). Technique:
// breaker -- the process that asked as systemd for ssh.service hands its
// connection over and ends, and the files place its number in
// ssh.service, as a process that took the number would be; oracle: the
// connection is given nothing, and the control -- a process of ssh.service
// asking itself, after it -- is given the credential.
#[test]
fn no_credential_goes_to_a_connection_whose_process_ended_though_its_number_is_the_unit_s() {
    let at = short();
    let socket = at.path().join("give");
    let listener = UnixListener::bind(&socket).expect("bound");
    let name = format!("{}/unit/ssh.service/token", random_part());
    let (mut connection, run) = atomos_testkit::peers::handed_over(
        (HANDING_TEST, HANDING),
        &socket,
        Some(&name),
        at.path(),
    );
    let processes = processes(at.path(), Some("ssh.service"));
    atomos_testkit::peers::placed(&processes, run, "/system.slice/ssh.service");
    let vault = Arc::new(a_vault());
    let giver = Giver {
        table: table(),
        vault: Arc::clone(&vault),
        kept: Arc::new(Mutex::new(
            opened_or_made(
                Place::Memory,
                vault.device_vault_key().expect("a key"),
                &vault,
                None,
            )
            .expect("a device vault")
            .0,
        )),
        issued: Arc::new(RwLock::new(Issued::default())),
        user: atomos_syscall::process::getuid().as_raw(),
        processes,
    };
    std::thread::spawn(move || give::serve(&listener, &giver, &mut Recording::default()));
    let mut handed = Vec::new();
    std::io::Read::read_to_end(&mut connection, &mut handed).expect("read");
    assert_eq!(handed, b"");
    // The control: a process of ssh.service, asking itself.
    assert_eq!(
        asked_as_systemd(&socket, "ssh.service", "token"),
        b"the token"
    );
}

// Requirement: what a unit hands over is kept for that unit alone, named
// by the kernel (Q-016, Q-128, R22.35). Technique: breaker -- the process
// that connected hands its connection over and ends, its number placed in
// the unit the table lets keep; oracle: the keyring refuses and says the
// process ended, nothing is kept, and the control -- this process of that
// unit handing the same over -- is kept.
#[test]
fn nothing_is_kept_from_a_connection_whose_process_ended_though_its_number_is_the_keeper_s() {
    use std::io::Read as _;
    let at = short();
    let socket = at.path().join("keep");
    let listener = UnixListener::bind(&socket).expect("bound");
    let (mut connection, run) =
        atomos_testkit::peers::handed_over((HANDING_TEST, HANDING), &socket, None, at.path());
    let processes = processes(at.path(), Some(KEEPER));
    atomos_testkit::peers::placed(&processes, run, &format!("/system.slice/{KEEPER}"));
    let vault = Arc::new(a_vault());
    let kept = Arc::new(Mutex::new(
        opened_or_made(
            Place::Memory,
            vault.device_vault_key().expect("a key"),
            &vault,
            None,
        )
        .expect("a device vault")
        .0,
    ));
    let keeper = Keeper {
        patience: keep::PATIENCE,
        table: table(),
        vault: Arc::clone(&vault),
        kept: Arc::clone(&kept),
        processes,
    };
    std::thread::spawn(move || keep::serve(&listener, &keeper, &mut Recording::default()));
    // Refused before anything it hands over is read: asked with nothing,
    // which leaves nothing unread to reset the connection before the
    // answer.
    connection
        .shutdown(std::net::Shutdown::Write)
        .expect("all written");
    let mut answer = String::new();
    connection.read_to_string(&mut answer).expect("an answer");
    assert_eq!(
        answer,
        "refused: the process that connected ended while it was judged\n"
    );
    assert!(
        !kept
            .lock()
            .expect("not poisoned")
            .holds("ssh_host_ed25519_key")
    );
    // The control: this process, of the keeper's unit.
    assert_eq!(
        keep::hand_over(&socket, "ssh_host_ed25519_key", b"the host key")
            .expect("the keyring answered")
            .map_err(|refused| refused.to_string()),
        Ok(())
    );
}

#[test]
fn the_unit_that_loads_a_pool_s_key_is_given_it_derived_and_nobody_else_is() {
    // Q-131, Q-369: the key of the pool the table names, derived from the
    // vault each time it is asked -- the same each time, and the vault's own
    // for that pool -- and stored nowhere; another pool's, or another unit's
    // asking, gets nothing in its place.
    let temporary = directory("pool");
    let open = std::fs::File::open(temporary.path()).expect("the directory opened");
    let socket = socket_in(&open, "give");
    let vault = Arc::new(a_vault());
    let kept = opened_or_made(
        Place::Memory,
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("a device vault")
    .0;
    let mut table = Table::default();
    table
        .read("storage", "pool\tatomos-pool-key-data.service\tkey\tdata\n")
        .expect("a table");
    let listener = UnixListener::bind(&socket).expect("bound");
    let giver = Giver {
        table,
        vault: Arc::clone(&vault),
        kept: Arc::new(Mutex::new(kept)),
        issued: Arc::new(RwLock::new(Issued::default())),
        user: atomos_syscall::process::getuid().as_raw(),
        processes: processes(temporary.path(), Some("atomos-pool-key-data.service")),
    };
    std::thread::spawn(move || give::serve(&listener, &giver, &mut Recording::default()));

    let derived = vault.pool_key("data").expect("a key");
    for _ in 0..2 {
        assert_eq!(
            asked_as_systemd(&socket, "atomos-pool-key-data.service", "key"),
            derived.expose_secret().to_vec()
        );
    }
    assert_eq!(
        asked_as_systemd(&socket, "atomos-pool-key-data.service", "other"),
        b""
    );
    assert_eq!(
        asked_as_systemd(&socket, "atomos-pool-key-system.service", "key"),
        b""
    );
}

/// Verifies: REQ-VAULT-363. Technique: partition -- the login daemon's
/// unit asking for its credential, and another credential and unit.
/// Oracle: specification (the coordinator's answer (b) to
/// 03-ledgergeneration, 2026-12-30): the login daemon is handed the
/// persons' records' key the vault derives, never the unlock key, and
/// nobody else is.
#[test]
fn the_login_daemon_alone_is_given_the_persons_records_key() {
    let temporary = directory("persons");
    let open = std::fs::File::open(temporary.path()).expect("the directory opened");
    let socket = socket_in(&open, "give");
    let vault = Arc::new(a_vault());
    let mut table = Table::default();
    table
        .read(
            "desktop",
            "persons\tatomos-login.service\tpersons-records-key\n",
        )
        .expect("a table");
    let listener = UnixListener::bind(&socket).expect("bound");
    let giver = Giver {
        table,
        vault: Arc::clone(&vault),
        kept: Arc::new(Mutex::new(kept_refused(
            Refusal::NotKnown {
                path: temporary.path().join(device_vault::FILE),
            },
            None,
        ))),
        issued: Arc::new(RwLock::new(Issued::default())),
        user: atomos_syscall::process::getuid().as_raw(),
        processes: processes(temporary.path(), Some("atomos-login.service")),
    };
    std::thread::spawn(move || give::serve(&listener, &giver, &mut Recording::default()));
    let records = vault.persons_key().expect("a key");
    assert_eq!(
        asked_as_systemd(&socket, "atomos-login.service", "persons-records-key"),
        records.expose_secret().to_vec()
    );
    assert_ne!(
        records.expose_secret(),
        vault.early_key().expect("a key").expose_secret()
    );
    for (unit, credential) in [
        ("atomos-login.service", "other"),
        ("atomos-greeter.service", "persons-records-key"),
    ] {
        assert_eq!(
            asked_as_systemd(&socket, unit, credential),
            b"",
            "{unit} {credential}"
        );
    }
}

#[test]
fn a_unit_the_table_names_hands_over_what_is_kept_once() {
    let temporary = directory("keep");
    let at = temporary.path();
    let open = std::fs::File::open(at).expect("the directory opened");
    let socket = socket_in(&open, "keep");
    let file = at.join(device_vault::FILE);
    let vault = Arc::new(a_vault());
    let kept = Arc::new(Mutex::new(
        opened_or_made(
            Place::File(file.clone()),
            vault.device_vault_key().expect("a key"),
            &vault,
            None,
        )
        .expect("a device vault")
        .0,
    ));
    let listener = UnixListener::bind(&socket).expect("bound");
    let keeper = Keeper {
        patience: keep::PATIENCE,
        table: table(),
        vault: Arc::clone(&vault),
        kept: Arc::clone(&kept),
        processes: processes(at, Some(KEEPER)),
    };
    std::thread::spawn(move || keep::serve(&listener, &keeper, &mut Recording::default()));

    let handed = |entry: &str, secret: &[u8]| {
        keep::hand_over(&socket, entry, secret).expect("the keyring answered")
    };
    assert_eq!(handed("ssh_host_ed25519_key", b"the host key"), Ok(()));
    for (entry, secret, why) in [
        ("ssh_host_ed25519_key", &b"another key"[..], "kept already"),
        ("api_token", b"x", "in the vault this image was built with"),
        ("another", b"x", "may not keep another"),
    ] {
        let refused = handed(entry, secret).expect_err("refused");
        assert!(
            refused.why.contains(why),
            "{entry}: {}",
            atomos_error::said(&refused)
        );
    }
    let too_much = vec![b'x'; keep::MOST + 1];
    assert!(
        handed("ssh_host_ed25519_key", &too_much)
            .expect_err("refused")
            .why
            .contains("more than")
    );

    // Written to the pool before it answered, and the same on the next boot.
    let again = opened_or_made(
        Place::File(file),
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("opened")
    .0;
    assert_eq!(
        again
            .get("ssh_host_ed25519_key")
            .expect("held")
            .expose_secret(),
        b"the host key"
    );
}

/// Verifies: REQ-VAULT-375. Technique: boundary. Oracle: specification.
///
/// Under a patience the test gives, far short of the shipped one, so that
/// no run waits the shipped one out: beyond it, a unit that hands nothing
/// over and does not say it is done is refused, saying so, once the
/// patience given is spent and before the shipped [`keep::PATIENCE`] has
/// passed -- a keyring that served with the shipped one whatever it is
/// given fails here; before it, the next unit, which hands its entry over
/// at once, is answered and its entry kept.
#[test]
fn a_unit_that_hands_nothing_over_is_refused_once_the_patience_given_is_spent() {
    use std::io::{Read as _, Write as _};
    use std::time::Instant;

    // A hundredth of the shipped patience: short enough that no run waits
    // the shipped one out, and reckoned from it rather than said anew.
    let given = keep::PATIENCE / 100;
    let temporary = directory("keep-patience");
    let open = std::fs::File::open(temporary.path()).expect("the directory opened");
    let socket = socket_in(&open, "keep");
    let vault = Arc::new(a_vault());
    let kept = Arc::new(Mutex::new(
        opened_or_made(
            Place::Memory,
            vault.device_vault_key().expect("a key"),
            &vault,
            None,
        )
        .expect("a device vault")
        .0,
    ));
    let listener = UnixListener::bind(&socket).expect("bound");
    // Both units connect before the keyring answers either: the silent one
    // first, then one that hands its entry over and says it is done, so
    // that what it hands over waits whole, however late it is read.
    let started = Instant::now();
    let silent = UnixStream::connect(&socket).expect("connected");
    let mut next = UnixStream::connect(&socket).expect("connected");
    next.write_all(b"ssh_host_ed25519_key\nthe host key")
        .expect("written");
    next.shutdown(std::net::Shutdown::Write)
        .expect("all written");
    let keeper = Keeper {
        patience: given,
        table: table(),
        vault,
        kept: Arc::clone(&kept),
        processes: processes(temporary.path(), Some(KEEPER)),
    };
    std::thread::spawn(move || keep::serve(&listener, &keeper, &mut Recording::default()));

    let answered = |stream: UnixStream| {
        let mut answer = String::new();
        Uninterrupted::new(stream, Timeout::Answer.duration())
            .read_to_string(&mut answer)
            .expect("answered");
        answer
    };
    let answer = answered(silent);
    let waited = started.elapsed();
    assert!(
        (given..keep::PATIENCE).contains(&waited),
        "answered after {waited:?}, the patience given {given:?}, the shipped {:?}",
        keep::PATIENCE
    );
    assert_eq!(
        answer,
        format!("refused: {KEEPER} handed nothing over: nothing arrived within {given:?}\n")
    );
    assert_eq!(answered(next), "kept\n");
    assert!(
        kept.lock()
            .expect("not poisoned")
            .holds("ssh_host_ed25519_key")
    );
}

/// Verifies: REQ-VAULT-149. Technique: partition. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn a_unit_the_table_names_is_given_a_server_s_certificate_for_its_names() {
    // Q-263: the time service's server's, to serve NTS with -- issued at
    // every start from the machine's issuing intermediate its vault holds
    // (Q-485), for the names the table says, and its key the certificate's;
    // its chain verifies to the project's root, which the vault does not
    // hold.
    let mut vault = a_vault();
    let root = issuing_in(&mut vault, std::time::SystemTime::now());
    let mut table = Table::default();
    table
        .read(
            "atomos-time-serve",
            "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw-a\t\
             gw.office.example.com,gw.lan.office.example.com\n",
        )
        .expect("a table");
    let issued = issue::issued(
        &table,
        &vault,
        std::time::SystemTime::now(),
        Periods::Shipped,
    )
    .expect("issued");

    let temporary = directory("server");
    let open = std::fs::File::open(temporary.path()).expect("the directory opened");
    let socket = socket_in(&open, "give");
    let listener = UnixListener::bind(&socket).expect("bound");
    let vault = Arc::new(vault);
    let giver = Giver {
        table,
        vault: Arc::clone(&vault),
        kept: Arc::new(Mutex::new(
            opened_or_made(
                Place::Memory,
                vault.device_vault_key().expect("a key"),
                &vault,
                None,
            )
            .expect("a device vault")
            .0,
        )),
        issued: Arc::new(RwLock::new(issued)),
        user: atomos_syscall::process::getuid().as_raw(),
        processes: processes(temporary.path(), Some("atomos-time-serve.service")),
    };
    std::thread::spawn(move || give::serve(&listener, &giver, &mut Recording::default()));
    let server_has = |credential: &str| {
        String::from_utf8(asked_as_systemd(
            &socket,
            "atomos-time-serve.service",
            credential,
        ))
        .expect("text")
    };
    let (chain, key_pem) = (server_has("nts.pem"), server_has("nts.key"));
    let certificates = Certificate::read_pem_chain(chain.as_bytes()).expect("a chain");
    assert_eq!(
        certificates.len(),
        2,
        "the server's, and the intermediate: {chain}"
    );
    let (server, intermediate) = (&certificates[0], &certificates[1]);
    assert_eq!(
        intermediate.subject_common_name().as_deref(),
        Some("atomos office servers"),
        "the instance's servers' intermediate, the machine's own"
    );
    // Signed by the intermediate, which chains to the root.
    let anchor = Certificate::read_pem(root.certificate().expect("its certificate").as_bytes())
        .expect("the root");
    certificate::verify(
        server,
        std::slice::from_ref(intermediate),
        &[anchor],
        &certificate::Verification::default(),
    )
    .expect("signed by the intermediate");
    assert_eq!(
        server.dns_names().expect("its names"),
        ["gw.office.example.com", "gw.lan.office.example.com"]
    );
    let key = PrivateKey::read_pem(key_pem.as_bytes()).expect("a key");
    assert!(server.certifies(&key));
}

#[test]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn a_pair_member_is_given_its_certificate_and_its_pair_s_authority_alone() {
    // Decision 0128: Kea's failover between a router pair's members --
    // issued at every start from the pair's own authority, which the vault
    // holds under the pair's entry, not from the project's root: the
    // partner's certificate has to chain to it, and no other machine's
    // does. Its certificate is good for both ends of the connection.
    let mut vault = a_vault();
    let now = std::time::SystemTime::now();
    let authority = pair_in(&mut vault, now);
    let unit = "atomos-kea@lan.service";
    let mut table = Table::default();
    table
        .read(
            "kea-lan",
            &format!(
                "peer\t{unit}\tfailover.pem\tfailover.key\tfailover-authority.pem\tpair_gw\t\
                 gw-a.lan.office.example.com\n"
            ),
        )
        .expect("a table");
    let issued = issue::issued(&table, &vault, now, Periods::Shipped).expect("issued");
    // No issuing intermediate is asked for: the vault holds none.
    assert!(vault.get(ISSUING).is_err());
    assert!(issued.validity().is_some());

    let temporary = directory("peer");
    let open = std::fs::File::open(temporary.path()).expect("the directory opened");
    let socket = socket_in(&open, "give");
    let listener = UnixListener::bind(&socket).expect("bound");
    let vault = Arc::new(vault);
    let giver = Giver {
        table,
        vault: Arc::clone(&vault),
        kept: Arc::new(Mutex::new(
            opened_or_made(
                Place::Memory,
                vault.device_vault_key().expect("a key"),
                &vault,
                None,
            )
            .expect("a device vault")
            .0,
        )),
        issued: Arc::new(RwLock::new(issued)),
        user: atomos_syscall::process::getuid().as_raw(),
        processes: processes(temporary.path(), Some("atomos-kea@lan.service")),
    };
    std::thread::spawn(move || give::serve(&listener, &giver, &mut Recording::default()));
    let kea_has = |credential: &str| {
        String::from_utf8(asked_as_systemd(&socket, unit, credential)).expect("text")
    };
    let (chain, key_pem, anchor) = (
        kea_has("failover.pem"),
        kea_has("failover.key"),
        kea_has("failover-authority.pem"),
    );
    assert_eq!(anchor, authority.certificate().expect("its certificate"));
    let certificates = Certificate::read_pem_chain(chain.as_bytes()).expect("a chain");
    assert_eq!(
        certificates.len(),
        2,
        "the member's, and the peers': {chain}"
    );
    let (member, peers) = (&certificates[0], &certificates[1]);
    let anchor = Certificate::read_pem(anchor.as_bytes()).expect("the authority");
    // The peers' intermediate is signed by the pair's authority, and the
    // member's certificate by the peers' intermediate.
    certificate::verify(
        peers,
        &[],
        std::slice::from_ref(&anchor),
        &certificate::Verification::default(),
    )
    .expect("the peers' intermediate is signed by the pair's authority");
    certificate::verify(
        member,
        std::slice::from_ref(peers),
        &[anchor],
        &certificate::Verification::default(),
    )
    .expect("the member's certificate is signed by the peers' intermediate");
    assert_eq!(
        member.dns_names().expect("its names"),
        ["gw-a.lan.office.example.com"]
    );
    let key = PrivateKey::read_pem(key_pem.as_bytes()).expect("a key");
    assert!(member.certifies(&key));
}

#[test]
fn what_is_issued_from_two_authorities_is_valid_within_both() {
    // A member that serves NTS from the project's CA and fails over from
    // its pair's: the keyring's watch issues again before the first of
    // them ends, and while the later of them has not begun.
    use std::time::Duration;

    let now = std::time::SystemTime::now();
    let mut vault = a_vault();
    // The pair's authority made ten years less fifty days before the
    // machine's intermediate, which lasts ninety days: the pair's ends first.
    let pair = pair_in(&mut vault, now - Duration::from_hours(3_600 * 24))
        .ends()
        .expect("it ends");
    issuing_in(&mut vault, now);
    let issuing =
        atomos_pki::authority::Issued::read(vault.get(ISSUING).expect("held").expose_secret())
            .expect("read")
            .ends();
    assert!(pair < issuing);
    let mut table = Table::default();
    table
        .read(
            "both",
            "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw-a\tgw-a.office.example.com\n\
             peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    let valid = |periods: Periods| {
        issue::issued(&table, &vault, now, periods)
            .expect("issued")
            .validity()
            .expect("valid")
    };
    // The sooner authority's end, not the machine's intermediate's alone,
    // and each certificate's own lifetime: the long run's whole, an image's
    // cut at the sooner authority's end, which it never outlasts.
    let short = valid(Periods::Short);
    assert_eq!(short.authority_ends, pair);
    assert_eq!(short.ends - short.begins, Periods::Short.lasts());
    let shipped = valid(Periods::Shipped);
    assert_eq!(shipped.authority_ends, pair);
    assert!(shipped.ends <= pair);
    assert!(short.ends < shipped.ends);
}

#[test]
fn a_pair_member_s_certificate_is_not_issued_from_an_authority_the_vault_has_not() {
    // A vault without the pair's authority -- a vault the build of the
    // members did not make it in -- is said, naming the entry.
    let vault = a_vault();
    let mut table = Table::default();
    table
        .read(
            "kea-lan",
            "peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    let why = issue::issued(
        &table,
        &vault,
        std::time::SystemTime::now(),
        Periods::Shipped,
    )
    .expect_err("no authority to issue from")
    .to_string();
    assert!(why.contains("pair_gw"), "{why}");
    assert!(
        why.contains("the build of a machine that needs one makes it"),
        "{why}"
    );
    // An entry that is no authority: said, as the authority says it.
    let mut vault = a_vault();
    vault
        .put("pair_gw", &Buffer::from(&b"no authority"[..]))
        .expect("put");
    let why = issue::issued(
        &table,
        &vault,
        std::time::SystemTime::now(),
        Periods::Shipped,
    )
    .expect_err("no authority in it")
    .to_string();
    assert!(
        why.contains("reading a router pair's authority from the vault"),
        "{why}"
    );
}

#[test]
fn nothing_is_issued_for_nobody_and_nothing_from_no_intermediate() {
    // A table that asks for no certificate: no key made.
    let vault = a_vault();
    assert!(
        issue::issued(
            &table(),
            &vault,
            std::time::SystemTime::now(),
            Periods::Shipped
        )
        .expect("nothing to issue")
        .is_empty()
    );
    // One that does, and a vault with no issuing intermediate: said, with
    // what to do.
    let mut asking = Table::default();
    asking
        .read(
            "atomos-time-serve",
            "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw-a\t\
             gw-a.office.example.com\n",
        )
        .expect("a table");
    let why = issue::issued(
        &asking,
        &vault,
        std::time::SystemTime::now(),
        Periods::Shipped,
    )
    .expect_err("no intermediate to issue from")
    .to_string();
    assert!(
        why.contains(ISSUING) && why.contains("the build of a machine that needs one makes it"),
        "{why}"
    );
    let given = asking
        .given("atomos-time-serve.service", "nts.pem")
        .expect("given");
    assert!(issue::issues(given) && !issue::issues("api_token"));
    // The project's root where the intermediate is to be: refused as a
    // root, never issued from -- a machine's vault holds no root.
    let mut rooted = a_vault();
    let root = atomos_pki::authority::Root::made(
        "office",
        "office.example.com",
        std::time::SystemTime::now(),
    )
    .expect("a root");
    rooted
        .put(ISSUING, &root.entry().expect("written"))
        .expect("put");
    let why = issue::issued(
        &asking,
        &rooted,
        std::time::SystemTime::now(),
        Periods::Shipped,
    )
    .expect_err("no root issues on a machine")
    .to_string();
    assert!(why.contains("a root, never an intermediate"), "{why}");
    // An intermediate, and a clock before 1970: no time to issue from, said
    // so.
    let mut issuing = a_vault();
    issuing_in(&mut issuing, std::time::SystemTime::now());
    let before = std::time::SystemTime::UNIX_EPOCH - std::time::Duration::from_secs(1);
    let why = issue::issued(&asking, &issuing, before, Periods::Shipped)
        .expect_err("no time to issue at")
        .to_string();
    assert!(why.contains("before 1970"), "{why}");
}

/// An early key, as the early unit derives one from the unlock key that
/// opened a vault.
fn an_early_key() -> EarlyKey {
    Vault::create(&SecretBox::new("p".into()), Cost::FLOOR)
        .and_then(|vault| vault.early_key())
        .expect("derived")
}

/// The unlock key of `byte`s.
fn an_unlock_key(byte: u8) -> UnlockKey {
    UnlockKey::unsealed(&[byte; UNLOCK_KEY]).expect("32 bytes")
}

/// The early unit, answering at `socket` until it has given all it holds,
/// or the keyring took the unlock key: the unit of the asker read under
/// `processes`, whatever the test says the kernel says of it
/// ([`asking_as`]); what it said with it.
fn early_unit(
    (socket, processes): (&Path, &Path),
    key: Option<EarlyKey>,
    unlock: Option<UnlockKey>,
    user: u32,
) -> std::thread::JoinHandle<(std::io::Result<()>, Recording)> {
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket).expect("bound");
    let giving = Giving {
        key,
        unlock,
        user,
        processes: processes.to_owned(),
    };
    std::thread::spawn(move || {
        let mut said = Recording::default();
        (early::serve(&listener, giving, &mut said), said)
    })
}

/// Asked of the early unit as `unit` -- in no unit for none --, in the
/// kernel's word as the test's directory `processes` says it.
fn asking_as(processes: &Path, unit: Option<&str>) {
    let group = unit.map_or_else(
        || "/system.slice".to_owned(),
        |unit| format!("/system.slice/{unit}"),
    );
    atomos_testkit::peers::placed(processes, std::process::id(), &group);
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn the_early_key_and_the_unlock_key_are_given_once_each_to_their_units_alone() {
    let temporary = directory("early");
    let open = std::fs::File::open(temporary.path()).expect("the directory opened");
    let socket = socket_in(&open, "give");
    let key = an_early_key();
    let expected = key.expose_secret().to_vec();
    let me = atomos_syscall::process::getuid().as_raw();
    let processes = temporary.path().join("proc");
    asking_as(&processes, None);
    let at = (socket.as_path(), processes.as_path());
    let served = early_unit(at, Some(key), Some(an_unlock_key(7)), me);

    // A unit it gives nothing, a process in none, and the keyring naming
    // its end for the key: nothing, and nothing taken.
    asking_as(&processes, Some("evil.service"));
    assert_eq!(asked_as_systemd(&socket, early::KEY_UNIT, early::KEY), b"");
    assert!(early::fetch(&socket).is_none());
    asking_as(&processes, None);
    assert_eq!(asked_as_systemd(&socket, early::KEY_UNIT, early::KEY), b"");
    asking_as(&processes, Some(early::KEYRING_UNIT));
    assert_eq!(asked_as_systemd(&socket, early::KEY_UNIT, early::KEY), b"");
    // The unit that loads the key, asking unnamed or for another
    // credential: nothing.
    asking_as(&processes, Some(early::KEY_UNIT));
    assert!(early::fetch(&socket).is_none());
    assert_eq!(asked_as_systemd(&socket, early::KEY_UNIT, "other"), b"");
    // A unit that reads nothing more before its key is written costs it
    // nothing: asked again, it is given it. The early unit is held at who
    // asks -- its read of the asker's group waits on a named pipe -- until
    // the asker has shut its reading side, so the write is refused every
    // time.
    let group = held_at_the_group(&processes);
    let gone = connected_as_systemd(&socket, early::KEY_UNIT, early::KEY);
    gone.shutdown(std::net::Shutdown::Read).expect("shut");
    released(&group, &format!("/system.slice/{}", early::KEY_UNIT));
    let mut nothing = Vec::new();
    std::io::Read::read_to_end(&mut &gone, &mut nothing).expect("read");
    assert_eq!(nothing, b"");
    drop(gone);
    // As systemd asks: the key -- once.
    assert_eq!(
        asked_as_systemd(&socket, early::KEY_UNIT, early::KEY),
        expected
    );
    assert_eq!(asked_as_systemd(&socket, early::KEY_UNIT, early::KEY), b"");
    // The keyring: the unlock key, and then the early unit ends.
    asking_as(&processes, Some(early::KEYRING_UNIT));
    let handed = early::fetch(&socket).expect("the unlock key");
    assert_eq!(handed.expose_secret(), &[7; UNLOCK_KEY]);
    served.join().expect("served").0.expect("all given");
    assert!(early::fetch(&socket).is_none(), "nothing answers any more");

    // The keyring takes the unlock key before the early key was asked for
    // (the coordinator's ruling of 2026-12-30 on block earlywindow): the
    // keyring starts after the local filesystems, which wait for the early
    // key, so nobody asks for it after -- given to nobody, said, and the
    // unit ends, without a clock.
    let served = early_unit(at, Some(an_early_key()), Some(an_unlock_key(7)), me);
    asking_as(&processes, Some(early::KEYRING_UNIT));
    let handed = early::fetch(&socket).expect("the unlock key");
    assert_eq!(handed.expose_secret(), &[7; UNLOCK_KEY]);
    let (ended, said) = served.join().expect("served");
    ended.expect("ended");
    assert_eq!(
        said.said(),
        [KEYRING_EARLY_GIVEN.id, KEYRING_EARLY_NOT_ASKED_FOR.id]
    );
    assert_eq!(said.entries[1].priority, Priority::Warning);
    assert!(
        said.entries[1].text.starts_with("the early key "),
        "{said:?}"
    );
    assert!(
        UnixStream::connect(&socket).is_err(),
        "nothing answers once it ended"
    );
    // An unlock key not held is not given; and another user than root is
    // given nothing. The first serving is left waiting in its thread until
    // the test's process ends: no clock ends it, and nobody it gives
    // anything asks; its socket's name is taken by the next.
    let served = early_unit(at, Some(an_early_key()), None, me.wrapping_add(1));
    asking_as(&processes, Some(early::KEY_UNIT));
    assert_eq!(asked_as_systemd(&socket, early::KEY_UNIT, early::KEY), b"");
    drop(served);
    let served = early_unit(at, Some(an_early_key()), None, me);
    asking_as(&processes, Some(early::KEYRING_UNIT));
    assert!(early::fetch(&socket).is_none());
    asking_as(&processes, Some(early::KEY_UNIT));
    assert_eq!(
        asked_as_systemd(&socket, early::KEY_UNIT, early::KEY).len(),
        atomos_vault::EARLY_KEY
    );
    served.join().expect("served").0.expect("all given");
    // Nothing answering, or an answer of nothing, is no unlock key.
    assert!(early::fetch(&temporary.path().join("absent")).is_none());
    let silent = UnixListener::bind(socket_in(&open, "silent")).expect("bound");
    let answered = std::thread::spawn(move || drop(silent.accept()));
    assert!(early::fetch(&socket_in(&open, "silent")).is_none());
    answered.join().expect("answered");
}

// Requirement: the early key goes to the unit that loads it alone, named by
// the kernel (Q-399, R22.35). Technique: breaker -- the process that asked
// as systemd for that unit hands its connection over and ends, its number
// placed in the unit; oracle: the connection is given nothing, and the key
// is given once all the same to the unit's process asking after it (the
// control), which a share given away could not be.
#[test]
fn the_early_key_goes_to_no_connection_whose_process_ended_though_its_number_is_the_unit_s() {
    let at = short();
    let socket = at.path().join("give");
    let listener = UnixListener::bind(&socket).expect("bound");
    let name = format!("{}/unit/{}/{}", random_part(), early::KEY_UNIT, early::KEY);
    let (mut connection, run) = atomos_testkit::peers::handed_over(
        (HANDING_TEST, HANDING),
        &socket,
        Some(&name),
        at.path(),
    );
    let processes = at.path().join("proc");
    asking_as(&processes, Some(early::KEY_UNIT));
    atomos_testkit::peers::placed(
        &processes,
        run,
        &format!("/system.slice/{}", early::KEY_UNIT),
    );
    let key = an_early_key();
    let expected = key.expose_secret().to_vec();
    let giving = Giving {
        key: Some(key),
        unlock: None,
        user: atomos_syscall::process::getuid().as_raw(),
        processes,
    };
    let served =
        std::thread::spawn(move || early::serve(&listener, giving, &mut Recording::default()));
    let mut given = Vec::new();
    std::io::Read::read_to_end(&mut connection, &mut given).expect("read");
    assert_eq!(given, b"");
    // The control: the unit's process, asking itself.
    assert_eq!(
        asked_as_systemd(&socket, early::KEY_UNIT, early::KEY),
        expected
    );
    served.join().expect("served").expect("all given");
}

#[test]
fn a_socket_that_takes_no_connection_ends_the_early_unit_with_what_it_said() {
    // Bound and never listening: accept(2) refuses at once, and the early
    // unit says so rather than waiting for a connection that cannot come.
    let temporary = directory("early-refused");
    let open = std::fs::File::open(temporary.path()).expect("the directory opened");
    let end = atomos_syscall::net::socket(
        atomos_syscall::net::AddressFamily::UNIX,
        atomos_syscall::net::SocketType::STREAM,
        None,
    )
    .expect("a socket");
    atomos_syscall::net::bind(
        &end,
        &atomos_syscall::net::SocketAddrUnix::new(socket_in(&open, "deaf")).expect("a path"),
    )
    .expect("bound");
    let giving = Giving {
        key: Some(an_early_key()),
        unlock: None,
        user: 0,
        processes: PathBuf::from("/nonexistent"),
    };
    assert!(early::serve(&UnixListener::from(end), giving, &mut Recording::default()).is_err());
}

#[test]
fn a_pair_member_is_given_the_certificate_kept_from_its_last_issue_where_another_cannot_be() {
    // F11: a vault that no longer holds the pair's authority -- or one that
    // does not issue -- never leaves the member's DHCP server without the
    // certificate it fails over with. The one issued last is kept in the
    // device vault, across a boot, and given then, said as critical; the
    // servers' certificates are issued all the same, and the other way
    // round.

    let now = std::time::SystemTime::now();
    let mut vault = a_vault();
    issuing_in(&mut vault, now);
    pair_in(&mut vault, now);
    let mut table = Table::default();
    table
        .read(
            "both",
            "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw-a\tgw-a.office.example.com\n\
             peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    let unit = "atomos-kea@lan.service";
    let [certificate, key, anchor] = ["failover.pem", "failover.key", "failover-authority.pem"]
        .map(|credential| table.given(unit, credential).expect("given").to_owned());
    let nts = table
        .given("atomos-time-serve.service", "nts.pem")
        .expect("given")
        .to_owned();
    let temporary = directory("kept-peer");
    let file = temporary.path().join(device_vault::FILE);
    let open = |vault: &Vault| {
        opened_or_made(
            Place::File(file.clone()),
            vault.device_vault_key().expect("a key"),
            vault,
            None,
        )
        .expect("opened")
        .0
    };
    let bytes = |issued: &Issued, entry: &str| {
        issued
            .get(entry)
            .map(|secret| secret.expose_secret().to_vec())
    };

    // Issued, and kept as it is: nothing to say but that the servers'
    // certificates were issued.
    let mut kept = open(&vault);
    let (first, said) = issuing::issued_or_kept(&table, &vault, &mut kept, now, Periods::Short);
    assert_eq!(
        said.iter()
            .map(|&(priority, message, _)| (priority, message.id))
            .collect::<Vec<_>>(),
        [(Priority::Info, KEYRING_INTERMEDIATE_ISSUED.id)]
    );
    assert!(!first.holds_a_kept_one() && first.watched());
    let loud = |said: Vec<Said>| -> Vec<Said> {
        said.into_iter()
            .filter(|(priority, ..)| *priority != Priority::Info)
            .collect()
    };
    for entry in [&certificate, &key, &anchor] {
        assert!(kept.holds(&issue::kept_as(entry)), "{entry}");
        assert_eq!(
            kept.get(&issue::kept_as(entry))
                .expect("kept")
                .expose_secret(),
            bytes(&first, entry).expect("issued")
        );
    }
    assert_eq!(
        issue::kept_as(&certificate),
        "peer_atomos-kea_40lan_2eservice_2ffailover_2epem"
    );

    // The next boot, the pair's authority gone from the vault: the one kept
    // given, as critical, and the servers' certificates issued all the
    // same.
    assert!(vault.remove("pair_gw"));
    let mut kept = open(&vault);
    let (second, said) = issuing::issued_or_kept(&table, &vault, &mut kept, now, Periods::Short);
    let said = loud(said);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Critical);
    assert_eq!(said[0].1, &KEYRING_PAIR_CERTIFICATE_FROM_BEFORE);
    // The unit and the authority it could not be issued from.
    assert!(
        said[0].2.starts_with("atomos-kea@lan.service ") && said[0].2.contains("pair_gw"),
        "{said:?}"
    );
    assert!(second.holds_a_kept_one());
    for entry in [&certificate, &key, &anchor] {
        assert_eq!(bytes(&second, entry), bytes(&first, entry), "{entry}");
    }
    assert!(bytes(&second, &nts).is_some_and(|issued| Some(issued) != bytes(&first, &nts)));
}

#[test]
fn what_is_issued_names_the_authority_that_ends_first() {
    // The watch says the authority that ends first by its own entry: the
    // machine's issuing intermediate where it ends first, a pair's
    // authority where that does, and the pair's on a member issued nothing
    // of the project's CA.
    use std::time::Duration;

    let now = std::time::SystemTime::now();
    let days = |days: u64| Duration::from_hours(days * 24);
    let mut table = Table::default();
    table
        .read(
            "both",
            "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw-a\t\
             gw-a.office.example.com\n\
             peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    // The intermediate, of ninety days, issued forty-five days ago, against
    // a pair's authority made now; and issued now against a pair's authority
    // of ten years made ten years less fifty days ago.
    for (issuing_made, pair_made, ending) in [
        (now - days(45), now, ISSUING),
        (now, now - days(3_600), "pair_gw"),
    ] {
        let mut vault = a_vault();
        issuing_in(&mut vault, issuing_made);
        pair_in(&mut vault, pair_made);
        let issued = issue::issued(&table, &vault, now, Periods::Short).expect("issued");
        assert_eq!(issued.ending_authority(), Some(ending));
    }
    let mut pair_only = Table::default();
    pair_only
        .read(
            "kea-lan",
            "peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    let mut vault = a_vault();
    pair_in(&mut vault, now);
    let issued = issue::issued(&pair_only, &vault, now, Periods::Short).expect("issued");
    assert_eq!(issued.ending_authority(), Some("pair_gw"));
    assert!(issue::Issued::default().ending_authority().is_none());
}

#[test]
fn a_pair_member_s_certificate_is_issued_and_kept_where_the_project_s_root_is_not() {
    // Each part on its own: the machine's issuing intermediate gone and the
    // pair's authority there, the member's issued and kept anew, and the
    // servers' certificates said as an error, given to nobody.

    let now = std::time::SystemTime::now();
    let mut table = Table::default();
    table
        .read(
            "both",
            "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw-a\tgw-a.office.example.com\n\
             peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    let certificate = table
        .given("atomos-kea@lan.service", "failover.pem")
        .expect("given")
        .to_owned();
    let nts = table
        .given("atomos-time-serve.service", "nts.pem")
        .expect("given")
        .to_owned();
    let mut vault = a_vault();
    pair_in(&mut vault, now);
    let mut fresh = opened_or_made(
        Place::Memory,
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("made")
    .0;
    let (issued, said) = issuing::issued_or_kept(&table, &vault, &mut fresh, now, Periods::Short);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Error);
    assert_eq!(said[0].1, &KEYRING_INTERMEDIATE_NOT_ISSUED);
    assert!(said[0].2.contains(ISSUING), "{said:?}");
    assert!(issued.get(&certificate).is_some() && issued.get(&nts).is_none());
    assert!(!issued.holds_a_kept_one());
    assert!(fresh.holds(&issue::kept_as(&certificate)));
}

#[test]
fn a_pair_member_s_certificate_that_cannot_be_kept_is_given_all_the_same_and_said() {
    // The device vault's file cannot be written -- its directory gone --
    // as a member's certificate is issued: given, and said as a warning,
    // since a later failure to issue finds an older one kept, or none.

    let now = std::time::SystemTime::now();
    let mut vault = a_vault();
    pair_in(&mut vault, now);
    let mut table = Table::default();
    table
        .read(
            "kea-lan",
            "peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    let certificate = table
        .given("atomos-kea@lan.service", "failover.pem")
        .expect("given")
        .to_owned();
    let temporary = directory("unkept-peer");
    let pool = temporary.path().join("pool");
    std::fs::create_dir(&pool).expect("a directory");
    let mut kept = opened_or_made(
        Place::File(pool.join(device_vault::FILE)),
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("made")
    .0;
    std::fs::remove_dir_all(&pool).expect("gone");
    let (issued, said) = issuing::issued_or_kept(&table, &vault, &mut kept, now, Periods::Short);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Warning);
    assert_eq!(said[0].1, &KEYRING_PAIR_CERTIFICATE_NOT_KEPT);
    assert!(
        said[0].2.starts_with("atomos-kea@lan.service's "),
        "{said:?}"
    );
    assert!(issued.get(&certificate).is_some() && issued.watched());
    assert!(!kept.holds(&issue::kept_as(&certificate)));
}

#[test]
fn a_pair_member_s_kept_set_outlives_a_write_that_fails_as_it_is_issued_anew() {
    // State transition through the keyring's own keep of a name it holds
    // (decision 0128): a member's certificate, key and authority kept at one
    // start; issued anew while the device vault cannot be written: the new
    // set given and said as a warning, and the set kept before still held,
    // whole, in memory and on the pool -- what a later failure to issue
    // gives in its place.
    use atomos_journal::Priority;

    let now = std::time::SystemTime::now();
    let mut vault = a_vault();
    pair_in(&mut vault, now);
    let mut table = Table::default();
    table
        .read(
            "kea-lan",
            "peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    let entries = ["failover.pem", "failover.key", "failover-authority.pem"].map(|credential| {
        table
            .given("atomos-kea@lan.service", credential)
            .expect("given")
            .to_owned()
    });
    let temporary = directory("kept-member");
    let file = temporary.path().join(device_vault::FILE);
    let open = || {
        opened_or_made(
            Place::File(file.clone()),
            vault.device_vault_key().expect("a key"),
            &vault,
            None,
        )
        .expect("opened")
        .0
    };
    let held = |kept: &Kept| {
        entries.clone().map(|entry| {
            kept.get(&issue::kept_as(&entry))
                .expect("kept")
                .expose_secret()
                .to_vec()
        })
    };
    let given = |issued: &Issued| {
        entries
            .clone()
            .map(|entry| issued.get(&entry).expect("given").expose_secret().to_vec())
    };

    let mut kept = open();
    let (first, said) = issuing::issued_or_kept(&table, &vault, &mut kept, now, Periods::Short);
    assert_eq!(said, []);
    let first = given(&first);
    assert_eq!(held(&kept), first);

    Fault::Unwritable.injected(&file);
    let (second, said) = issuing::issued_or_kept(&table, &vault, &mut kept, now, Periods::Short);
    Fault::Unwritable.lifted(&file);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Warning);
    assert!(
        said[0].2.starts_with(
            "atomos-kea@lan.service's certificate for its router pair was issued and could not \
             be kept"
        ),
        "{said:?}"
    );
    let second = given(&second);
    assert_eq!(second[2], first[2], "one authority, one anchor");
    assert_eq!(held(&kept), first);
    assert_eq!(held(&open()), first);

    // Written again, the set issued now replaces it whole.
    let third = issue::issued(&table, &vault, now, Periods::Short).expect("issued");
    issue::keep_members(&table, &third, &mut kept).expect("kept");
    let third = given(&third);
    assert_eq!(held(&kept), third);
    assert_eq!(held(&open()), third);
}

#[test]
fn what_the_watch_issues_again_for_two_members_is_kept_for_both_or_neither() {
    // Partition of the watch's keep (decision 0128; `keep_members`): two
    // pair members' sets issued again are kept in one write -- a write that
    // fails keeps neither, both sets from before held and on the pool; a
    // failure after it (its marks not made) keeps both, and says so.

    let now = std::time::SystemTime::now();
    let mut vault = a_vault();
    pair_in(&mut vault, now);
    let mut table = Table::default();
    table
        .read(
            "kea",
            "peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n\
             peer\tatomos-kea@guest.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.guest.office.example.com\n",
        )
        .expect("a table");
    let certificates = ["atomos-kea@lan.service", "atomos-kea@guest.service"]
        .map(|unit| issue::kept_as(table.given(unit, "failover.pem").expect("given")));
    let temporary = directory("two-members");
    let file = temporary.path().join(device_vault::FILE);
    let marks = temporary.path().join("marks");
    let open = |marks: Option<PathBuf>| {
        opened_or_made(
            Place::File(file.clone()),
            vault.device_vault_key().expect("a key"),
            &vault,
            marks,
        )
        .expect("opened")
        .0
    };
    let held = |kept: &Kept| {
        certificates
            .clone()
            .map(|name| kept.get(&name).expect("kept").expose_secret().to_vec())
    };
    let issued_now = || issue::issued(&table, &vault, now, Periods::Short).expect("issued");
    let given = |issued: &Issued| {
        ["atomos-kea@lan.service", "atomos-kea@guest.service"].map(|unit| {
            issued
                .get(table.given(unit, "failover.pem").expect("given"))
                .expect("issued")
                .expose_secret()
                .to_vec()
        })
    };

    let mut kept = open(Some(marks.clone()));
    let first = issued_now();
    issue::keep_members(&table, &first, &mut kept).expect("kept");
    assert_eq!(held(&kept), given(&first));

    // The write fails: neither member's set is the new one.
    Fault::Unwritable.injected(&file);
    let refused = issue::keep_members(&table, &issued_now(), &mut kept).expect_err("unwritten");
    Fault::Unwritable.lifted(&file);
    assert!(!refused.is_kept(), "{}", atomos_error::said(&refused));
    assert_eq!(held(&kept), given(&first));
    assert_eq!(held(&open(None)), given(&first));

    // Written, and the marks not made: both kept, and said so.
    std::fs::remove_dir_all(&marks).expect("marks gone");
    std::fs::write(&marks, b"").expect("a file where the marks are");
    let third = issued_now();
    let unmarked = issue::keep_members(&table, &third, &mut kept).expect_err("unmarked");
    assert!(unmarked.is_kept(), "{}", atomos_error::said(&unmarked));
    assert_eq!(held(&kept), given(&third));
    assert_eq!(held(&open(None)), given(&third));
    assert!(
        issue::unkept(
            "a router pair member's certificate was issued again",
            &unmarked
        )
        .2
        .starts_with("a router pair member's certificate was issued again and kept: "),
    );
}

#[test]
fn a_pair_member_is_given_no_certificate_where_none_is_issued_or_kept() {
    // Nothing kept -- a device vault in memory, this boot's alone -- and
    // no pair's authority in the vault: nothing given, said as critical,
    // and the servers' certificates issued all the same.

    let now = std::time::SystemTime::now();
    let mut vault = a_vault();
    issuing_in(&mut vault, now);
    let mut table = Table::default();
    table
        .read(
            "both",
            "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw-a\tgw-a.office.example.com\n\
             peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    let certificate = table
        .given("atomos-kea@lan.service", "failover.pem")
        .expect("given")
        .to_owned();
    let nts = table
        .given("atomos-time-serve.service", "nts.pem")
        .expect("given")
        .to_owned();
    let mut nothing = opened_or_made(
        Place::Memory,
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("made")
    .0;
    let (issued, said) = issuing::issued_or_kept(&table, &vault, &mut nothing, now, Periods::Short);
    let critical: Vec<&Said> = said
        .iter()
        .filter(|(priority, ..)| *priority == Priority::Critical)
        .collect();
    assert_eq!(critical.len(), 1, "{said:?}");
    assert_eq!(critical[0].1, &KEYRING_PAIR_CERTIFICATE_NONE);
    assert!(
        critical[0].2.starts_with("atomos-kea@lan.service "),
        "{said:?}"
    );
    assert!(!issued.holds_a_kept_one() && issued.get(&certificate).is_none());
    assert!(issued.get(&nts).is_some());
}

/// The names in `directory`, in order: what a test holds a directory to
/// where nothing may be written in it.
fn listed(directory: &Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = std::fs::read_dir(directory)
        .expect("listed")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    names.sort();
    names
}

/// The host key a test keeps.
fn host_key() -> Buffer {
    Buffer::from(&b"the host key"[..])
}

/// Verifies: REQ-VAULT-342, REQ-VAULT-343, REQ-VAULT-344, REQ-VAULT-345,
/// D-20261225-0413-3. Technique: decision table over the device vault at a
/// start -- its file not there and its pool's record planning it; made and
/// there; made and not there, the record's word `lost`; not there and no
/// word at all; its directory not on its pool; no pool at all -- to what
/// comes of it: made once and said at info, opened, refused as lost with
/// nothing written, refused as not known, refused as not open, kept in
/// memory. Oracle: the owner's D-20261225-0413-3 ("never created empty"),
/// the coordinator's rulings of 2026-12-29 (a loss only on the record's
/// word, silence not known, a pool not open never a loss, no device vault in
/// memory where the machine has a pool) and Q-114; over the real file
/// system.
#[test]
fn a_device_vault_is_made_once_opened_after_and_refused_as_the_start_says() {
    let temporary = directory("decided");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let vault = a_vault();
    let key = || vault.device_vault_key().expect("a key");

    // Not there, the record planning it: nothing until it is asked, then
    // made, once, and said at info.
    let marks = at.join("marks");
    let mut kept = kept_open(
        Place::File(file.clone()),
        key(),
        &vault,
        Some(marks.clone()),
    )
    .expect("open");
    assert!(kept.is_undecided() && !file.exists() && !marks.exists());
    assert_eq!((kept.place(), kept.refusal()), (None, None));
    let said = kept.make().expect("made");
    assert_eq!(
        said.iter()
            .map(|(priority, message, _)| (*priority, message.id))
            .collect::<Vec<_>>(),
        [(Priority::Info, KEYRING_DEVICE_VAULT_MADE.id)]
    );
    assert!(file.exists() && marks.is_dir() && !kept.is_undecided());
    assert_eq!(kept.place(), Some(&Place::File(file.clone())));
    // The record's word after it -- whatever it is -- leaves it open.
    assert!(kept.lost());
    assert_eq!(kept.decide(), Ok(()));
    assert_eq!(kept.make().expect("made already"), []);
    kept.keep(&[("ssh_host_ed25519_key", &host_key())])
        .expect("kept");
    let written = std::fs::read(&file).expect("written");

    // Made and there: opened as it is; asked to make it -- a start cut
    // after its making and before its record --, nothing is made and the
    // file is as it was.
    let mut opened = kept_open(Place::File(file.clone()), key(), &vault, None).expect("opened");
    assert!(opened.holds("ssh_host_ed25519_key"));
    assert_eq!(opened.make().expect("nothing to make"), []);
    assert!(opened.lost(), "an open device vault stays open");
    assert_eq!(opened.decide(), Ok(()));
    assert_eq!(std::fs::read(&file).expect("as it was"), written);

    // Made and not there, the record's word `lost`: nothing made nor
    // written, refused, every entry with it.
    std::fs::remove_file(&file).expect("taken away");
    let before = listed(at);
    let again = at.join("marks-again");
    let mut lost = kept_open(
        Place::File(file.clone()),
        key(),
        &vault,
        Some(again.clone()),
    )
    .expect("open");
    assert!(lost.is_undecided() && !lost.holds("ssh_host_ed25519_key"));
    assert!(lost.get("ssh_host_ed25519_key").is_err());
    assert!(matches!(
        lost.keep(&[("ssh_host_ed25519_key", &host_key())]),
        Err(Failure::Undecided { path }) if path == file
    ));
    assert!(!lost.lost());
    let refusal = Refusal::Lost { path: file.clone() };
    assert_eq!(lost.decide(), Err((refusal.clone(), true)));
    assert_eq!(lost.decide(), Err((refusal.clone(), false)));
    assert_eq!(lost.refusal(), Some(&refusal));
    assert_eq!(refusal.message(), &KEYRING_DEVICE_VAULT_LOST);
    // A loss is never made good: not asked to make, nor kept into.
    assert!(matches!(lost.make(), Err(Failure::Refused(ref why)) if *why == refusal));
    assert!(matches!(
        lost.keep(&[("ssh_host_ed25519_key", &host_key())]),
        Err(Failure::Refused(ref why)) if *why == refusal
    ));
    assert_eq!(
        listed(at),
        before,
        "something was written where the vault is lost"
    );
    says_lost(&refusal, &file);

    // Not there, and no word at all -- the unit that reads the record
    // killed before it spoke: not known, never lost, and nothing written.
    let mut unknown = kept_open(Place::File(file.clone()), key(), &vault, None).expect("open");
    let not_known = Refusal::NotKnown { path: file.clone() };
    assert_eq!(unknown.decide(), Err((not_known.clone(), true)));
    assert_eq!(not_known.message(), &KEYRING_DEVICE_VAULT_NOT_KNOWN);
    // Told lost too late: the gate's word stands for this start.
    assert!(!unknown.lost());
    assert_eq!(unknown.refusal(), Some(&not_known));
    assert_eq!(listed(at), before);

    // Its directory not on its pool: refused from the start as not open,
    // never kept in memory in its place, and nothing marked.
    let not_open = Refusal::NotOpen {
        directory: at.to_owned(),
    };
    let off = at.join("marks-off");
    let mut refused = kept_refused(not_open.clone(), Some(off.clone()));
    assert_eq!((refused.len(), refused.place()), (0, None));
    assert!(matches!(refused.make(), Err(Failure::Refused(ref why)) if *why == not_open));
    assert!(!refused.lost());
    assert_eq!(refused.decide(), Err((not_open.clone(), true)));
    assert_eq!(not_open.message(), &KEYRING_DEVICE_VAULT_NOT_OPEN);
    assert!(!off.exists());
    assert!(
        not_open
            .to_string()
            .contains("none is kept in memory in its place")
    );

    // No pool at all: in memory, as meant (Q-114).
    kept_in_memory(key(), &vault);
}

/// That `refusal`, the device vault at `file` lost, says so whole: the
/// file, that none is made anew, what is held, the way in, and that no
/// backup holds it; and, with its journal message's remedy, that a new
/// installation on the same TPM is refused as behind -- by the refusal it
/// then meets, not this one -- while the earlier anchors stand, promised as
/// no way back before 06-tpmownerauth renews them (REQ-VAULT-374; the
/// interdiff reviews 1 and 2, finding 1 each).
fn says_lost(refusal: &Refusal, file: &Path) {
    let said = refusal.to_string();
    for part in [
        file.display().to_string(),
        "no new one is made in its place (D-20261225-0413-3)".to_owned(),
        "The SSH server and what takes its keys from the device vault are held".to_owned(),
        "the machine is reached at its console".to_owned(),
        "No backup puts it back".to_owned(),
    ] {
        assert!(said.contains(&part), "{said}");
    }
    for said in [
        said.as_str(),
        KEYRING_DEVICE_VAULT_LOST.logged.expect("logged").remedy,
    ] {
        assert!(
            said.contains("A new installation on this TPM is refused as behind")
                && said.contains("06-tpmownerauth")
                && !said.contains("refused the same way")
                && !said.contains("anew makes a new one"),
            "{said}"
        );
    }
}

/// A machine with no pool at all: its device vault, under `key`, in memory,
/// opened at once and keeping what it is given (Q-114).
fn kept_in_memory(key: DeviceVaultKey, vault: &Vault) {
    let mut memory = kept_open(Place::Memory, key, vault, None).expect("in memory");
    assert_eq!(memory.place(), Some(&Place::Memory));
    assert_eq!(memory.decide(), Ok(()));
    memory
        .keep(&[("ssh_host_ed25519_key", &host_key())])
        .expect("kept in memory");
    assert!(memory.holds("ssh_host_ed25519_key"));
}

/// Verifies: REQ-VAULT-343, D-20261225-0413-3. Technique: fault-injection,
/// a file that comes between the keyring's look and its making, and one
/// there that does not open. Oracle: the coordinator's ruling of
/// 2026-12-29 (the keyring keeps its own wall: a `make` where a vault file
/// exists, readable or not, is refused and leaves the file as it is) and
/// 01-madeonce's coretech-r41 read (the first making never writes over a
/// file there).
#[test]
fn a_making_never_writes_over_a_file_that_is_there() {
    let temporary = directory("made-over");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let vault = a_vault();
    let key = || vault.device_vault_key().expect("a key");

    // Not there as it looked; there as it makes: refused, the file as it
    // came, refused for this start as not made.
    let mut kept = kept_open(Place::File(file.clone()), key(), &vault, None).expect("open");
    std::fs::write(&file, b"somebody's").expect("written meanwhile");
    assert!(kept.make().is_err());
    assert_eq!(std::fs::read(&file).expect("there"), b"somebody's");
    assert!(matches!(
        kept.refusal(),
        Some(Refusal::NotMade { path, .. }) if *path == file
    ));
    assert_eq!(
        kept.refusal().map(Refusal::message),
        Some(&KEYRING_DEVICE_VAULT_NOT_MADE)
    );
    assert!(
        kept.refusal()
            .is_some_and(|why| why.to_string().contains("the next start makes it"))
    );

    // There and not a device vault: not opened at all, so nothing is ever
    // asked to make it, and the file is as it was.
    assert!(kept_open(Place::File(file.clone()), key(), &vault, None).is_err());
    assert_eq!(std::fs::read(&file).expect("there"), b"somebody's");
}

/// Verifies: REQ-VAULT-342, D-20261225-0413-3. Technique: state transition,
/// a device vault refused at this start, then asked for over the real
/// sockets. Oracle: the owner's rule (what hangs on what is missing is not
/// started, everything else starts): every give and keep that reaches the
/// device vault is refused with its cause, and what the vault the image
/// carries holds is given as ever.
#[test]
fn a_refused_device_vault_refuses_its_own_entries_and_the_vault_gives_on() {
    let temporary = directory("refused-half");
    let at = temporary.path();
    let open = std::fs::File::open(at).expect("the directory opened");
    let file = at.join(device_vault::FILE);
    let vault = Arc::new(a_vault());
    let refusal = Refusal::Lost { path: file.clone() };
    let kept = Arc::new(Mutex::new(kept_refused(refusal.clone(), None)));

    let giving = socket_in(&open, "give");
    let listener = UnixListener::bind(&giving).expect("bound");
    let giver = Giver {
        table: table(),
        vault: Arc::clone(&vault),
        kept: Arc::clone(&kept),
        issued: Arc::new(RwLock::new(Issued::default())),
        user: atomos_syscall::process::getuid().as_raw(),
        processes: processes(&at.join("given"), Some("ssh.service")),
    };
    std::thread::spawn(move || give::serve(&listener, &giver, &mut Recording::default()));
    // The device vault's entry: nothing given, nothing made in its place.
    assert_eq!(
        asked_as_systemd(&giving, "ssh.service", "ssh_host_ed25519_key"),
        b""
    );
    // The vault's, which a unit may keep the name of too: given as ever.
    assert_eq!(
        asked_as_systemd(&giving, "ssh.service", "token"),
        b"the token"
    );

    let keeping = socket_in(&open, "keep");
    let listener = UnixListener::bind(&keeping).expect("bound");
    let keeper = Keeper {
        patience: keep::PATIENCE,
        table: table(),
        vault: Arc::clone(&vault),
        kept,
        processes: processes(&at.join("kept"), Some(KEEPER)),
    };
    std::thread::spawn(move || keep::serve(&listener, &keeper, &mut Recording::default()));
    let refused = keep::hand_over(&keeping, "ssh_host_ed25519_key", b"a new key")
        .expect("the keyring answered")
        .expect_err("refused");
    assert!(
        refused.why.contains(&refusal.to_string()),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(!file.exists());
}

/// Verifies: REQ-VAULT-342, REQ-VAULT-345, D-20261225-0413-3. Technique:
/// equivalence partitioning over each refusal, said by the gate. Oracle:
/// the coordinator's ruling 1 of 2026-12-29 (one catalogue message per
/// refusal, told apart by its name, never by a field; decision 0256), said
/// once at the error level.
#[test]
fn the_gate_says_each_refusal_once_as_its_own_message() {
    let temporary = directory("said-once");
    let at = temporary.path();
    let vault = a_vault();
    let file = at.join(device_vault::FILE);
    for (refusal, message) in [
        (
            Refusal::Lost { path: file.clone() },
            &KEYRING_DEVICE_VAULT_LOST,
        ),
        (
            Refusal::NotOpen {
                directory: at.to_owned(),
            },
            &KEYRING_DEVICE_VAULT_NOT_OPEN,
        ),
        (
            Refusal::NotKnown { path: file.clone() },
            &KEYRING_DEVICE_VAULT_NOT_KNOWN,
        ),
    ] {
        let mut kept = match &refusal {
            Refusal::NotKnown { .. } => kept_open(
                Place::File(file.clone()),
                vault.device_vault_key().expect("a key"),
                &vault,
                None,
            )
            .expect("open"),
            _ => kept_refused(refusal.clone(), None),
        };
        if let Refusal::Lost { .. } = refusal {
            // Lost by the record's word, as its unit says it.
            kept = kept_open(
                Place::File(file.clone()),
                vault.device_vault_key().expect("a key"),
                &vault,
                None,
            )
            .expect("open");
            let mut heard = Recording::default();
            assert_eq!(
                decided::decided(decided::RECORD_UNIT, decided::LOST, &mut kept, &mut heard).ok(),
                Some("lost")
            );
            assert!(heard.entries.is_empty(), "the record's unit says it");
        }
        let mut heard = Recording::default();
        for _ in 0..2 {
            assert!(
                decided::decided(decided::KEPT_UNIT, decided::KEPT, &mut kept, &mut heard).is_err()
            );
        }
        assert_eq!(heard.said(), [message.id], "{refusal:?}");
        assert_eq!(heard.entries[0].priority, Priority::Error);
        assert_eq!(heard.entries[0].text, refusal.to_string());
    }
}
