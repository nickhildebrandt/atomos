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

mod holding;

use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, mpsc};

use atomos_cryptography::certificate::{self, Certificate};
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::password::Cost;
use atomos_cryptography::tls::Uninterrupted;
use atomos_journal::message::keyring::{
    KEYRING_CREDENTIAL_GIVEN, KEYRING_CREDENTIAL_NOT_GIVEN, KEYRING_DEVICE_VAULT_MADE,
    KEYRING_DEVICE_VAULT_WRITE_UNFINISHED, KEYRING_EARLY_NOT_ASKED_FOR, KEYRING_ENTRY_NOT_KEPT,
    KEYRING_INTERMEDIATE_ISSUED, KEYRING_INTERMEDIATE_NOT_ISSUED,
    KEYRING_PAIR_CERTIFICATE_FROM_BEFORE, KEYRING_PAIR_CERTIFICATE_NONE,
    KEYRING_PAIR_CERTIFICATE_NOT_KEPT,
};
use atomos_journal::{Priority, Recorded, Recording, Said, Sending};
use atomos_keyring::credentials::Table;
use atomos_keyring::device_vault::{self, Kept, Place};
use atomos_keyring::early::{self, Giving};
use atomos_keyring::give::{self, Giver};
use atomos_keyring::issue::{self, Issued};
use atomos_keyring::keep::{self, Keeper};
use atomos_keyring::periods::Periods;
use atomos_secret::{Buffer, SecretBox};
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;
use atomos_vault::{DeviceVault, EarlyKey, UNLOCK_KEY, UnlockKey, Vault};

use crate::holding::holds_exactly;

/// A vault with one entry, at the floor's cost.
fn a_vault() -> Vault {
    let passphrase = SecretBox::new("a long passphrase".to_owned().into_boxed_str());
    let mut vault = Vault::create(&passphrase, Cost::FLOOR).expect("a vault");
    vault
        .put("api_token", &Buffer::from(&b"the token"[..]))
        .expect("put");
    vault
}

/// Where a socket named `name` in `directory` is bound: through the
/// directory's open descriptor, `/proc/self/fd/N`, as the directory's own path
/// may be longer than a socket's address holds (108 bytes) where the checkout
/// lies deep.
fn socket_in(directory: &std::fs::File, name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!(
        "/proc/self/fd/{}/{name}",
        std::os::fd::AsRawFd::as_raw_fd(directory)
    ))
}

/// A directory of the test's own.
fn directory(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("atomos-keyring-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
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

/// A directory in `at` standing for `/proc`, which says this process runs
/// in `unit` of the system's manager -- in none, a slice's group, for
/// `None`: where the keyring reads which unit asks it.
fn processes(at: &Path, unit: Option<&str>) -> PathBuf {
    let processes = at.join("proc");
    let group = unit.map_or_else(
        || "/system.slice".to_owned(),
        |unit| format!("/system.slice/{unit}"),
    );
    atomos_testkit::peers::placed(&processes, std::process::id(), &group);
    processes
}

/// The part of an end's name systemd makes at random: 16 hexadecimal
/// digits, this process's number and a count of its own, so that no two
/// ends of this binary's tests -- threads of one process -- and of another
/// run of it share an abstract name, which is the network namespace's.
fn random_part() -> String {
    static COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{:08x}{count:08x}", std::process::id())
}

/// What the keyring gives over a connection whose end is named as systemd
/// names it, for `unit` and `credential`.
fn asked_as_systemd(socket: &Path, unit: &str, credential: &str) -> Vec<u8> {
    use std::io::Read as _;
    let mut given = Vec::new();
    connected_as_systemd(socket, unit, credential)
        .read_to_end(&mut given)
        .expect("read");
    given
}

/// A connection to the keyring whose end is named as systemd names it, for
/// `unit` and `credential`.
fn connected_as_systemd(socket: &Path, unit: &str, credential: &str) -> UnixStream {
    let end = atomos_syscall::net::socket(
        atomos_syscall::net::AddressFamily::UNIX,
        atomos_syscall::net::SocketType::STREAM,
        None,
    )
    .expect("a socket");
    let name = format!("{}/unit/{unit}/{credential}", random_part());
    atomos_syscall::net::bind(
        &end,
        &atomos_syscall::net::SocketAddrUnix::new_abstract_name(name.as_bytes()).expect("a name"),
    )
    .expect("bound");
    atomos_syscall::net::connect(
        &end,
        &atomos_syscall::net::SocketAddrUnix::new(socket).expect("a path"),
    )
    .expect("connected");
    UnixStream::from(end)
}

#[test]
fn a_first_boot_makes_the_device_vault_and_later_boots_open_it() {
    use atomos_journal::Priority;

    let temporary = directory("first-boot");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let marks = at.join("marks");
    let vault = a_vault();
    let (mut kept, said) = Kept::open(
        Place::File(file.clone()),
        vault.device_vault_key().expect("a key"),
        &vault,
        Some(marks.clone()),
    )
    .expect("made");
    assert!(file.exists() && kept.is_empty());
    // Made, and said as a warning (decision 0033; the owner, 2026-12-23
    // 04:23): as planned at a first start, and, where the machine has run
    // before, what it lost and where it is got back.
    assert_eq!(
        said,
        [(
            Priority::Warning,
            &KEYRING_DEVICE_VAULT_MADE,
            format!(
                "the device vault at {} was not there, and a new one is made, empty: on this \
                 machine's first start that is as planned (decision 0033); a machine that has \
                 run before has lost what it kept there -- its SSH host key, its router pair's \
                 certificates -- and gets it back only by restoring that file from its backup",
                file.display()
            )
        )]
    );
    kept.keep(&[("ssh_host_ed25519_key", &Buffer::from(&b"the host key"[..]))])
        .expect("kept");
    assert!(marks.join("ssh_host_ed25519_key").exists());

    // The next boot, with marks made afresh.
    std::fs::remove_dir_all(&marks).expect("marks gone");
    let (again, said) = Kept::open(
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
    let refused = Kept::open(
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

/// Verifies: REQ-VAULT-54, REQ-VAULT-55. Technique: state transition,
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
        .with_entries([("ssh_host_ed25519_key", &Buffer::from(&b"the host key"[..]))])
        .expect("put");
    let written = made.written().expect("written");
    let (_, rest) = written.split_once('\n').expect("a first line");
    for first in ["atomos vault", "atomos runtime vault"] {
        let bytes = format!("{first}\n{rest}");
        std::fs::write(&file, &bytes).expect("written");
        let refused = Kept::open(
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
    // The file as it was written opens, so what refused is the line alone.
    std::fs::write(&file, &written).expect("written");
    let opened = Kept::open(
        Place::File(file),
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("opened")
    .0;
    assert!(opened.holds("ssh_host_ed25519_key"));
}

#[test]
fn what_is_not_kept_is_not_held_and_says_where() {
    let temporary = directory("not-kept");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let vault = a_vault();
    let secret = Buffer::from(&b"a secret"[..]);
    let open = |place: Place, marks: Option<std::path::PathBuf>| {
        Kept::open(
            place,
            vault.device_vault_key().expect("a key"),
            &vault,
            marks,
        )
        .map(|(kept, _)| kept)
    };

    // A name no entry can have, in memory and in a file: refused, naming
    // where it would have been kept.
    let mut in_memory = open(Place::Memory, None).expect("in memory");
    assert_eq!(in_memory.place(), &Place::Memory);
    let refused = in_memory
        .keep(&[("no/name", &secret)])
        .expect_err("no name");
    assert!(
        matches!(&refused, device_vault::Failure::Vault { path, .. } if path.as_os_str() == "memory"),
        "{}",
        atomos_error::said(&refused)
    );
    let mut in_file = open(Place::File(file.clone()), None).expect("made");
    assert_eq!(in_file.place(), &Place::File(file.clone()));
    let refused = in_file.keep(&[("no/name", &secret)]).expect_err("no name");
    assert!(
        matches!(&refused, device_vault::Failure::Vault { path, .. } if *path == file),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(in_file.is_empty() && in_memory.is_empty());
    // What it shows of itself is where it is, never what it holds.
    in_memory.keep(&[("token", &secret)]).expect("kept");
    let shown = format!("{in_memory:?}");
    assert!(shown.starts_with("Kept { place: Memory"), "{shown}");
    assert!(!shown.contains("a secret"), "{shown}");

    // Its file gone from under it: not written, so not held in memory either.
    std::fs::remove_dir_all(at).expect("gone");
    let refused = in_file
        .keep(&[("token", &secret)])
        .expect_err("not written");
    assert!(
        matches!(&refused, device_vault::Failure::File { path, .. } if *path == file),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(!in_file.holds("token"));
    // Nowhere to make it -- neither the file nor its directory there:
    // refused, naming the file, and nothing made.
    let refused = open(Place::File(file.clone()), None).expect_err("no directory");
    assert!(
        matches!(&refused, device_vault::Failure::File { path, .. } if *path == file),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(!at.exists());

    // A file it cannot read, and marks it cannot make: refused, not made
    // afresh over it -- nothing is written, beside it either: a device_vault
    // vault is made only where its file is not there at all (boundary).
    std::fs::create_dir_all(&file).expect("a directory where the file is");
    let refused = open(Place::File(file.clone()), None).expect_err("unreadable");
    assert!(
        matches!(&refused, device_vault::Failure::File { path, .. } if *path == file),
        "{}",
        atomos_error::said(&refused)
    );
    let listed: Vec<_> = std::fs::read_dir(at)
        .expect("listed")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert_eq!(listed, [device_vault::FILE]);
    let marks = at.join("marks");
    std::fs::write(&marks, b"").expect("a file where the marks are");
    let mut marked = open(Place::Memory, Some(marks.clone())).expect("in memory");
    let refused = marked.keep(&[("token", &secret)]).expect_err("no marks");
    assert!(
        matches!(&refused, device_vault::Failure::Unmarked { name, path, .. }
            if name == "token" && *path == marks.join("token")),
        "{}",
        atomos_error::said(&refused)
    );
    // Kept all the same, as it says: only its mark is missing.
    assert!(
        refused
            .to_string()
            .starts_with("token is kept, and its mark at ")
    );
    assert!(marked.holds("token"));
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
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o500))
            .expect("its directory unwritable");
    }

    /// Takes it away again.
    fn lifted(self, file: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        let Self::Unwritable = self;
        let directory = file.parent().expect("its directory");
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
                Kept::open(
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
        let mut kept = Kept::open(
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

/// What befalls a keep among a model's steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Befalls {
    /// Nothing: it is kept.
    Nothing,
    /// A fault fails its write.
    Fault(Fault),
    /// The machine's power is cut once the keep began writing, and it
    /// starts again: the file as a cut at any step of its replacement
    /// leaves it (REQ-FILE-1) -- the old one, where the cut came before the
    /// new one had its name, a staging file of the new beside it where the
    /// file system has no unnamed files (`replacement::STAGING_PREFIX`),
    /// or the new one -- and what the keyring held gone with its memory.
    Cut {
        /// Whether the new file had its name.
        named: bool,
        /// Whether a staging file is left beside the old one.
        staged: bool,
    },
}

/// A step of the device vault's model: the entries a keep hands over, each
/// a name's index and its bytes, and what befalls it.
type Stepped = (Vec<(usize, Vec<u8>)>, Befalls);

/// Verifies: REQ-VAULT-57, REQ-TEST-271. Technique: state-transition, property, fault-injection. Oracle: invariant.
///
/// The invariant: the device vault holds what its model, a map, holds,
/// after every step. A sequence that fails is kept beside this file, and
/// tried first by every later run.
#[test]
fn what_is_held_is_always_what_was_last_written() {
    // Its own count of cases, as CASES says why.
    let kept = atomos_testkit::properties::with_cases_beside(CASES, file!());
    held_through(cut_off, kept).expect("every run holds exactly what was last written");
}

/// Verifies: REQ-TEST-271. Technique: fault-injection, property. Oracle: invariant.
///
/// The model's breaker: a cut that leaves the device vault's file half
/// written -- a write in place, as no replacement leaves it -- fails the
/// model's invariant, and proptest shrinks the sequence to the smallest
/// that shows it: one keep, cut. The sequence it finds is not kept: it is
/// the breaker's, not the product's.
#[test]
fn a_cut_that_leaves_the_vault_half_written_fails_the_model_in_one_step() {
    // Its own count of cases, as CASES says why.
    let unkept = atomos_testkit::properties::with_cases_unkept(CASES);
    let failed = held_through(torn, unkept).expect_err("a half-written vault fails the model");
    let proptest::test_runner::TestError::Fail(why, steps) = failed else {
        panic!("not a failing sequence: {failed:?}");
    };
    assert!(
        matches!(steps.as_slice(), [(_, Befalls::Cut { named: false, .. })]),
        "{steps:?}: {why}"
    );
}

/// The cases a run of the model takes, its own count rather than its
/// tier's (§5d rule 34).
// Each step writes the device vault and flushes it twice, and opens it
// again: 64 runs of up to 11 steps hold the property within the bound.
const CASES: u32 = 64;

/// The device vault's model run over generated sequences of steps, each
/// cut by `cut` where a power cut befalls it, by `configuration`.
fn held_through(
    cut: fn(&Path, &[u8], bool, bool),
    configuration: proptest::test_runner::Config,
) -> Result<(), proptest::test_runner::TestError<Vec<Stepped>>> {
    // Property over generated runs of keeps -- each of one entry or of
    // several at once, of new names and of names held, some of them failing
    // to be written at generated steps, both ways a write fails (a full
    // pool among them, as a write refused: its ENOSPC is tests/full.rs's),
    // and some cut by a power cut after a whole keep, the file left in each
    // of REQ-FILE-1's three outcomes -- the old content, the new under its
    // name, or the old beside the new staged -- and started again (the
    // writer's own steps are not cut here: they are the replacement's own
    // tests'): the model is a map, changed only by a keep that succeeds or
    // whose new file had its name when the power went, and after every
    // step the device vault held and the file on the pool, opened again,
    // both hold exactly the model (decision 0033; Q-335; Q-643, never
    // exempt); the start after a cut opens it whatever the cut left beside
    // it, and keeps on from it.
    use std::collections::BTreeMap;

    use proptest::prelude::{Just, any, prop_oneof};
    use proptest::strategy::Strategy as _;
    use proptest::test_runner::{TestCaseError, TestRunner};

    let vault = a_vault();
    let names = ["ssh_host_ed25519_key", "peer_certificate", "peer_key"];
    let step = (
        proptest::collection::vec(
            (
                0..names.len(),
                proptest::collection::vec(proptest::num::u8::ANY, 1..48),
            ),
            1..4,
        ),
        prop_oneof![
            3 => Just(Befalls::Nothing),
            2 => Just(Befalls::Fault(Fault::Unwritable)),
            2 => (any::<bool>(), any::<bool>())
                .prop_map(|(named, staged)| Befalls::Cut { named, staged }),
        ],
    );
    let mut runner = TestRunner::new(configuration);
    runner.run(&proptest::collection::vec(step, 1..12), |steps| {
        let temporary = directory("runs");
        let file = temporary.path().join(device_vault::FILE);
        let open = || {
            Kept::open(
                Place::File(file.clone()),
                vault.device_vault_key().expect("a key"),
                &vault,
                None,
            )
            .map(|(kept, _)| kept)
        };
        let mut kept = open().expect("made");
        let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (entries, befalls) in steps {
            let secrets: Vec<(&str, Buffer)> = entries
                .iter()
                .map(|(at, bytes)| (names[*at], Buffer::from(bytes.as_slice())))
                .collect();
            let handed: Vec<(&str, &Buffer)> = secrets
                .iter()
                .map(|(name, secret)| (*name, secret))
                .collect();
            if let Befalls::Fault(fault) = befalls {
                fault.injected(&file);
            }
            let before = std::fs::read(&file).expect("the device vault's file");
            let outcome = kept.keep(&handed);
            let kept_now = match (befalls, outcome) {
                (Befalls::Fault(fault), outcome) => {
                    fault.lifted(&file);
                    proptest::prop_assert!(
                        outcome.is_err(),
                        "{:?} was kept through {:?}",
                        entries,
                        fault
                    );
                    false
                }
                (Befalls::Nothing, Ok(())) => true,
                (Befalls::Cut { named, staged }, Ok(())) => {
                    cut(&file, &before, named, staged);
                    kept = open().map_err(|failure| {
                        TestCaseError::fail(format!(
                            "the start after a cut ({befalls:?}): {}",
                            atomos_error::said(&failure)
                        ))
                    })?;
                    named
                }
                (_, Err(failure)) => {
                    return Err(TestCaseError::fail(atomos_error::said(&failure)));
                }
            };
            if kept_now {
                // In order: a name given twice holds the later.
                for (at, bytes) in entries {
                    model.insert(names[at].to_owned(), bytes);
                }
            }
            let reopened =
                open().map_err(|failure| TestCaseError::fail(atomos_error::said(&failure)))?;
            if !holds_exactly(&kept, &model) || !holds_exactly(&reopened, &model) {
                return Err(TestCaseError::fail(format!(
                    "held {kept:?}, written {reopened:?}, the model {:?}",
                    model.keys().collect::<Vec<_>>()
                )));
            }
        }
        Ok(())
    })
}

/// The device vault at `file` as a power cut left it while a keep wrote
/// over `before`, its old bytes: the new file, where it had its name;
/// the old one otherwise, and a staging file of the new beside it where
/// `staged`.
fn cut_off(file: &Path, before: &[u8], named: bool, staged: bool) {
    if named {
        return;
    }
    let directory = file.parent().expect("its directory");
    if staged {
        let new = std::fs::read(file).expect("the new file");
        std::fs::write(
            directory.join(format!(
                "{}{}",
                atomos_syscall_process::replacement::STAGING_PREFIX,
                "aB3xY9"
            )),
            new,
        )
        .expect("the staging file left");
    }
    std::fs::write(file, before).expect("the old file, as the cut left it");
}

/// The breaker's cut: the device vault at `file` written in place over
/// `before` and cut halfway, its first half the new file's and the rest
/// the old one's -- whatever the cut's place, as a writer that writes in
/// place and no replacement leaves it.
fn torn(file: &Path, before: &[u8], _named: bool, _staged: bool) {
    let new = std::fs::read(file).expect("the new file");
    let half = new.len() / 2;
    let mut left = new[..half].to_vec();
    left.extend_from_slice(before.get(half..).unwrap_or_default());
    std::fs::write(file, left).expect("the half-written file");
}

#[test]
fn what_is_kept_with_its_mark_left_undone_is_answered_kept_and_said() {
    // Partition of a keep's failures (decision 0033): one after the file
    // holds the entry -- its mark not made, the marks' place a file -- is
    // no refusal: the unit hand over is answered `kept`, the entry is held
    // and on the pool, and a router pair member's certificate kept so is
    // said as kept, the mark named.
    use atomos_journal::Priority;
    use atomos_vault::authority::Root;

    let temporary = directory("unmarked");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let marks = at.join("marks");
    std::fs::write(&marks, b"").expect("a file where the marks are");
    let mut vault = a_vault();
    let now = std::time::SystemTime::now();
    let pair = Root::made("office pair gw", "office.example.com", now).expect("a root");
    vault
        .put("pair_gw", &pair.entry().expect("written"))
        .expect("put");
    let vault = Arc::new(vault);
    // Opened with its marks where none can be made, its file made; what is
    // on the pool read back without marks.
    let open = |marks: Option<PathBuf>| {
        Kept::open(
            Place::File(file.clone()),
            vault.device_vault_key().expect("a key"),
            &vault,
            marks,
        )
        .expect("opened")
        .0
    };
    let kept = Arc::new(Mutex::new(open(Some(marks.clone()))));

    let directory = std::fs::File::open(at).expect("the directory opened");
    let socket = socket_in(&directory, "keep");
    let listener = UnixListener::bind(&socket).expect("bound");
    let keeper = Keeper {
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
    let (_, said) = issue::issued_or_kept(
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
        Kept::open(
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
    assert_eq!(said.said(), [KEYRING_ENTRY_NOT_KEPT.name; 4], "{said:?}");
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
        .with_entries([("api_token", &Buffer::from(&b"kept"[..]))])
        .expect("put");
    std::fs::write(&file, device_vault.written().expect("written")).expect("written");
    let refused = Kept::open(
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
            KEYRING_CREDENTIAL_GIVEN.name,
            KEYRING_CREDENTIAL_GIVEN.name,
            KEYRING_CREDENTIAL_NOT_GIVEN.name,
            KEYRING_CREDENTIAL_NOT_GIVEN.name,
            KEYRING_CREDENTIAL_NOT_GIVEN.name,
            KEYRING_CREDENTIAL_NOT_GIVEN.name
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
    let mut kept = Kept::open(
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
                 issue\tssh.service\tnts.pem\tnts.key\tgw.office.example.com\n",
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
fn short() -> tempfile::TempDir {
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
            Kept::open(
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
        Kept::open(
            Place::Memory,
            vault.device_vault_key().expect("a key"),
            &vault,
            None,
        )
        .expect("a device vault")
        .0,
    ));
    let keeper = Keeper {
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
    let kept = Kept::open(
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

#[test]
fn a_unit_the_table_names_hands_over_what_is_kept_once() {
    let temporary = directory("keep");
    let at = temporary.path();
    let open = std::fs::File::open(at).expect("the directory opened");
    let socket = socket_in(&open, "keep");
    let file = at.join(device_vault::FILE);
    let vault = Arc::new(a_vault());
    let kept = Arc::new(Mutex::new(
        Kept::open(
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

    // A unit that hands nothing over, and does not say it is done, is
    // refused once the keyring's patience is spent.
    let silent = UnixStream::connect(&socket).expect("connected");
    let mut answer = String::new();
    std::io::Read::read_to_string(
        &mut Uninterrupted::new(silent, Timeout::Answer.duration()),
        &mut answer,
    )
    .expect("answered");
    assert!(
        answer.starts_with("refused: keeper.service handed nothing over: "),
        "{answer}"
    );

    // Written to the pool before it answered, and the same on the next boot.
    let again = Kept::open(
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

#[test]
fn a_unit_the_table_names_is_given_the_intermediate_issued_at_start() {
    // Q-201: from the root in the vault, at every start, and to the unit the
    // table gives it -- the root's certificate beside it.
    use atomos_vault::authority::{ENTRY, Root};

    let mut vault = a_vault();
    let root =
        Root::made("gw", "office.example.com", std::time::SystemTime::now()).expect("a root");
    vault
        .put(ENTRY, &root.entry().expect("written"))
        .expect("put");
    let mut table = Table::default();
    table
        .read(
            "signer",
            "give\tsigner.service\troot.pem\tca_root_certificate\n\
             give\tsigner.service\tservers.pem\tca_servers_certificate\n\
             give\tsigner.service\tservers.key\tca_servers_key\n",
        )
        .expect("a table");
    let issued = issue::issued(
        &table,
        &vault,
        std::time::SystemTime::now(),
        Periods::Shipped,
    )
    .expect("issued");

    let temporary = directory("issued");
    let open = std::fs::File::open(temporary.path()).expect("the directory opened");
    let socket = socket_in(&open, "give");
    let listener = UnixListener::bind(&socket).expect("bound");
    let vault = Arc::new(vault);
    let giver = Giver {
        table,
        vault: Arc::clone(&vault),
        kept: Arc::new(Mutex::new(
            Kept::open(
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
        processes: processes(temporary.path(), Some("signer.service")),
    };
    std::thread::spawn(move || give::serve(&listener, &giver, &mut Recording::default()));
    let signer_has = |credential: &str| {
        String::from_utf8(asked_as_systemd(&socket, "signer.service", credential)).expect("text")
    };
    let (root_pem, servers_pem, key_pem) = (
        signer_has("root.pem"),
        signer_has("servers.pem"),
        signer_has("servers.key"),
    );
    assert_eq!(root_pem, root.certificate().expect("its certificate"));
    let root_certificate = Certificate::read_pem(root_pem.as_bytes()).expect("a root");
    let servers = Certificate::read_pem(servers_pem.as_bytes()).expect("an intermediate");
    // Signed by the root, and chaining to it alone.
    certificate::verify(&servers, &[], &[root_certificate], None).expect("signed by the root");
    let key = PrivateKey::read_pem(key_pem.as_bytes()).expect("a key");
    assert!(servers.certifies(&key));
}

#[test]
fn a_unit_the_table_names_is_given_a_server_s_certificate_for_its_names() {
    // Q-263: the time service's server's, to serve NTS with -- issued at
    // every start from the intermediate issued with it, for the names the
    // table says, and its key the certificate's.
    use atomos_vault::authority::{ENTRY, Root};

    let mut vault = a_vault();
    let root =
        Root::made("gw", "office.example.com", std::time::SystemTime::now()).expect("a root");
    vault
        .put(ENTRY, &root.entry().expect("written"))
        .expect("put");
    let mut table = Table::default();
    table
        .read(
            "atomos-time-serve",
            "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tgw.office.example.com,gw.lan.office.example.com\n",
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
            Kept::open(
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
    // Signed by the intermediate, which chains to the root.
    let anchor = Certificate::read_pem(root.certificate().expect("its certificate").as_bytes())
        .expect("the root");
    certificate::verify(server, std::slice::from_ref(intermediate), &[anchor], None)
        .expect("signed by the intermediate");
    assert_eq!(
        server.dns_names(),
        ["gw.office.example.com", "gw.lan.office.example.com"]
    );
    let key = PrivateKey::read_pem(key_pem.as_bytes()).expect("a key");
    assert!(server.certifies(&key));
}

#[test]
fn a_pair_member_is_given_its_certificate_and_its_pair_s_authority_alone() {
    // Decision 0128: Kea's failover between a router pair's members --
    // issued at every start from the pair's own authority, which the vault
    // holds under the pair's entry, not from the project's root: the
    // partner's certificate has to chain to it, and no other machine's
    // does. Its certificate is good for both ends of the connection.
    use atomos_vault::authority::{ENTRY, Root};

    let mut vault = a_vault();
    let now = std::time::SystemTime::now();
    let authority = Root::made("office pair gw", "office.example.com", now).expect("a root");
    vault
        .put("pair_gw", &authority.entry().expect("written"))
        .expect("put");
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
    // The project's root is not asked for: the vault holds none.
    assert!(vault.get(ENTRY).is_err());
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
            Kept::open(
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
    certificate::verify(peers, &[], std::slice::from_ref(&anchor), None)
        .expect("the peers' intermediate is signed by the pair's authority");
    certificate::verify(member, std::slice::from_ref(peers), &[anchor], None)
        .expect("the member's certificate is signed by the peers' intermediate");
    assert_eq!(member.dns_names(), ["gw-a.lan.office.example.com"]);
    let key = PrivateKey::read_pem(key_pem.as_bytes()).expect("a key");
    assert!(member.certifies(&key));
}

#[test]
fn what_is_issued_from_two_authorities_is_valid_within_both() {
    // A member that serves NTS from the project's CA and fails over from
    // its pair's: the keyring's watch issues again before the first of
    // them ends, and while the later of them has not begun.
    use std::time::Duration;

    use atomos_vault::authority::{ENTRY, Root};

    let now = std::time::SystemTime::now();
    let mut vault = a_vault();
    // The pair's authority made a year before the project's: it ends first.
    let year = Duration::from_hours(365 * 24);
    let mut roots = Vec::new();
    for (entry, name, made) in [
        (ENTRY, "office", now),
        ("pair_gw", "office pair gw", now - year),
    ] {
        let root = Root::made(name, "office.example.com", made).expect("a root");
        vault
            .put(entry, &root.entry().expect("written"))
            .expect("put");
        roots.push(root.ends().expect("it ends"));
    }
    let (project, pair) = (roots[0], roots[1]);
    assert!(pair < project);
    let mut table = Table::default();
    table
        .read(
            "both",
            "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tgw-a.office.example.com\n\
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
    // The sooner root's end, not the project's alone, and each
    // intermediate's own lifetime, as each periods say.
    for periods in Periods::ALL {
        let validity = valid(periods);
        assert_eq!(validity.root_ends, pair);
        assert_eq!(validity.ends - validity.begins, periods.lasts());
    }
    assert!(valid(Periods::Short).ends < valid(Periods::Shipped).ends);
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
    assert!(why.contains("reading the root from the vault"), "{why}");
}

#[test]
fn nothing_is_issued_for_nobody_and_nothing_from_no_root() {
    use atomos_vault::authority::SERVERS_KEY;

    // A table that gives none of the CA's names: no key made.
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
    // One that does, and a vault with no root: said, with what to do.
    let mut asking = Table::default();
    asking
        .read(
            "signer",
            &format!("give\tsigner.service\tservers.key\t{SERVERS_KEY}\n"),
        )
        .expect("a table");
    let why = issue::issued(
        &asking,
        &vault,
        std::time::SystemTime::now(),
        Periods::Shipped,
    )
    .expect_err("no root to issue from")
    .to_string();
    assert!(
        why.contains("the build of a machine that needs one makes it"),
        "{why}"
    );
    assert!(issue::issues(SERVERS_KEY) && !issue::issues("api_token"));
    // A root, and a clock before 1970: no time to issue from, said so.
    let mut rooted = a_vault();
    let root = atomos_vault::authority::Root::made(
        "gw",
        "office.example.com",
        std::time::SystemTime::now(),
    )
    .expect("a root");
    rooted
        .put(
            atomos_vault::authority::ENTRY,
            &root.entry().expect("written"),
        )
        .expect("put");
    let before = std::time::SystemTime::UNIX_EPOCH - std::time::Duration::from_secs(1);
    let why = issue::issued(&asking, &rooted, before, Periods::Shipped)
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

/// The early unit, answering at `socket` until it has given all it holds or
/// `until`: the unit of the asker read under `processes`, whatever the test
/// says the kernel says of it ([`asking_as`]).
fn early_unit(
    (socket, processes): (&Path, &Path),
    key: Option<EarlyKey>,
    unlock: Option<UnlockKey>,
    user: u32,
    until: std::time::Instant,
) -> std::thread::JoinHandle<std::io::Result<()>> {
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket).expect("bound");
    let giving = Giving {
        key,
        unlock,
        user,
        processes: processes.to_owned(),
    };
    std::thread::spawn(move || early::serve(&listener, giving, until, &mut Recording::default()))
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
fn the_early_key_and_the_unlock_key_are_given_once_each_to_their_units_alone() {
    let temporary = directory("early");
    let open = std::fs::File::open(temporary.path()).expect("the directory opened");
    let socket = socket_in(&open, "give");
    let key = an_early_key();
    let expected = key.expose_secret().to_vec();
    let me = atomos_syscall::process::getuid().as_raw();
    let until = std::time::Instant::now() + Timeout::Answer.duration();
    let processes = temporary.path().join("proc");
    asking_as(&processes, None);
    let at = (socket.as_path(), processes.as_path());
    let served = early_unit(at, Some(key), Some(an_unlock_key(7)), me, until);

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
    served.join().expect("served").expect("all given");
    assert!(early::fetch(&socket).is_none(), "nothing answers any more");

    // Its patience run out before anybody asked: the key, or the unlock
    // key, is given to nobody, and it ends.
    for (key, unlock) in [(Some(an_early_key()), None), (None, Some(an_unlock_key(7)))] {
        early_unit(at, key, unlock, me, std::time::Instant::now())
            .join()
            .expect("served")
            .expect("ended");
    }
    // An unlock key nobody holds -- the TPM's, which the keyring takes
    // itself -- is not given; and another user than root is given nothing.
    let until = std::time::Instant::now() + Timeout::Answer.duration();
    let served = early_unit(at, Some(an_early_key()), None, me.wrapping_add(1), until);
    asking_as(&processes, Some(early::KEY_UNIT));
    assert_eq!(asked_as_systemd(&socket, early::KEY_UNIT, early::KEY), b"");
    drop(served);
    let served = early_unit(at, Some(an_early_key()), None, me, until);
    asking_as(&processes, Some(early::KEYRING_UNIT));
    assert!(early::fetch(&socket).is_none());
    asking_as(&processes, Some(early::KEY_UNIT));
    assert_eq!(
        asked_as_systemd(&socket, early::KEY_UNIT, early::KEY).len(),
        atomos_vault::EARLY_KEY
    );
    served.join().expect("served").expect("all given");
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
    let until = std::time::Instant::now() + Timeout::Answer.duration();
    let served = std::thread::spawn(move || {
        early::serve(&listener, giving, until, &mut Recording::default())
    });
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
    // unit says so rather than waiting out its patience.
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
    assert!(
        early::serve(
            &UnixListener::from(end),
            giving,
            std::time::Instant::now() + Timeout::Answer.duration(),
            &mut Recording::default()
        )
        .is_err()
    );
    // The unlock key, nobody asked for by its time: said, and the unit ends.
    let listener = UnixListener::bind(socket_in(&open, "late")).expect("bound");
    let giving = Giving {
        key: None,
        unlock: Some(an_unlock_key(7)),
        user: 0,
        processes: PathBuf::from("/nonexistent"),
    };
    let mut said = Recording::default();
    assert!(early::serve(&listener, giving, std::time::Instant::now(), &mut said).is_ok());
    assert_eq!(said.said(), [KEYRING_EARLY_NOT_ASKED_FOR.name]);
    assert_eq!(said.entries[0].priority, Priority::Warning);
    assert!(
        said.entries[0].text.starts_with("the unlock key "),
        "{said:?}"
    );
}

#[test]
fn a_pair_member_is_given_the_certificate_kept_from_its_last_issue_where_another_cannot_be() {
    // F11: a vault that no longer holds the pair's authority -- or one that
    // does not issue -- never leaves the member's DHCP server without the
    // certificate it fails over with. The one issued last is kept in the
    // device vault, across a boot, and given then, said as critical; the
    // internal CA's are issued all the same, and the other way round.
    use atomos_vault::authority::{ENTRY, Root};

    let now = std::time::SystemTime::now();
    let mut vault = a_vault();
    for (entry, name) in [(ENTRY, "office"), ("pair_gw", "office pair gw")] {
        let root = Root::made(name, "office.example.com", now).expect("a root");
        vault
            .put(entry, &root.entry().expect("written"))
            .expect("put");
    }
    let mut table = Table::default();
    table
        .read(
            "both",
            "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tgw-a.office.example.com\n\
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
        Kept::open(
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

    // Issued, and kept as it is: nothing to say but that the internal CA's
    // was issued.
    let mut kept = open(&vault);
    let (first, said) = issue::issued_or_kept(&table, &vault, &mut kept, now, Periods::Short);
    assert_eq!(
        said.iter()
            .map(|&(priority, message, _)| (priority, message.name))
            .collect::<Vec<_>>(),
        [(Priority::Info, KEYRING_INTERMEDIATE_ISSUED.name)]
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
    // given, as critical, and the internal CA's issued all the same.
    assert!(vault.remove("pair_gw"));
    let mut kept = open(&vault);
    let (second, said) = issue::issued_or_kept(&table, &vault, &mut kept, now, Periods::Short);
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
fn what_is_issued_names_the_root_that_ends_first() {
    // The watch says the root that ends first by its own entry: the
    // project's CA where it ends first, a pair's authority where that does,
    // and the pair's on a member given nothing of the CA's.
    use std::time::Duration;

    use atomos_vault::authority::{ENTRY, Root};

    let now = std::time::SystemTime::now();
    let year = Duration::from_hours(365 * 24);
    let mut table = Table::default();
    table
        .read(
            "both",
            "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tgw-a.office.example.com\n\
             peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    for (project_made, pair_made, ending) in
        [(now - year, now, ENTRY), (now, now - year, "pair_gw")]
    {
        let mut vault = a_vault();
        for (entry, name, made) in [
            (ENTRY, "office", project_made),
            ("pair_gw", "office pair gw", pair_made),
        ] {
            let root = Root::made(name, "office.example.com", made).expect("a root");
            vault
                .put(entry, &root.entry().expect("written"))
                .expect("put");
        }
        let issued = issue::issued(&table, &vault, now, Periods::Short).expect("issued");
        assert_eq!(issued.ending_root(), Some(ending));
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
    let pair = Root::made("office pair gw", "office.example.com", now).expect("a root");
    vault
        .put("pair_gw", &pair.entry().expect("written"))
        .expect("put");
    let issued = issue::issued(&pair_only, &vault, now, Periods::Short).expect("issued");
    assert_eq!(issued.ending_root(), Some("pair_gw"));
    assert!(issue::Issued::default().ending_root().is_none());
}

#[test]
fn a_pair_member_s_certificate_is_issued_and_kept_where_the_project_s_root_is_not() {
    // Each part on its own: the project's root gone and the pair's there,
    // the member's issued and kept anew, and the internal CA's said as an
    // error, given to nobody.
    use atomos_vault::authority::{ENTRY, Root};

    let now = std::time::SystemTime::now();
    let mut table = Table::default();
    table
        .read(
            "both",
            "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tgw-a.office.example.com\n\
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
    let pair = Root::made("office pair gw", "office.example.com", now).expect("a root");
    vault
        .put("pair_gw", &pair.entry().expect("written"))
        .expect("put");
    let mut fresh = Kept::open(
        Place::Memory,
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("made")
    .0;
    let (issued, said) = issue::issued_or_kept(&table, &vault, &mut fresh, now, Periods::Short);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Error);
    assert_eq!(said[0].1, &KEYRING_INTERMEDIATE_NOT_ISSUED);
    assert!(said[0].2.contains(ENTRY), "{said:?}");
    assert!(issued.get(&certificate).is_some() && issued.get(&nts).is_none());
    assert!(!issued.holds_a_kept_one());
    assert!(fresh.holds(&issue::kept_as(&certificate)));
}

#[test]
fn a_pair_member_s_certificate_that_cannot_be_kept_is_given_all_the_same_and_said() {
    // The device vault's file cannot be written -- its directory gone --
    // as a member's certificate is issued: given, and said as a warning,
    // since a later failure to issue finds an older one kept, or none.
    use atomos_vault::authority::Root;

    let now = std::time::SystemTime::now();
    let mut vault = a_vault();
    let pair = Root::made("office pair gw", "office.example.com", now).expect("a root");
    vault
        .put("pair_gw", &pair.entry().expect("written"))
        .expect("put");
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
    let mut kept = Kept::open(
        Place::File(pool.join(device_vault::FILE)),
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("made")
    .0;
    std::fs::remove_dir_all(&pool).expect("gone");
    let (issued, said) = issue::issued_or_kept(&table, &vault, &mut kept, now, Periods::Short);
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
    use atomos_vault::authority::Root;

    let now = std::time::SystemTime::now();
    let mut vault = a_vault();
    let pair = Root::made("office pair gw", "office.example.com", now).expect("a root");
    vault
        .put("pair_gw", &pair.entry().expect("written"))
        .expect("put");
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
        Kept::open(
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
    let (first, said) = issue::issued_or_kept(&table, &vault, &mut kept, now, Periods::Short);
    assert_eq!(said, []);
    let first = given(&first);
    assert_eq!(held(&kept), first);

    Fault::Unwritable.injected(&file);
    let (second, said) = issue::issued_or_kept(&table, &vault, &mut kept, now, Periods::Short);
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
    use atomos_vault::authority::Root;

    let now = std::time::SystemTime::now();
    let mut vault = a_vault();
    let pair = Root::made("office pair gw", "office.example.com", now).expect("a root");
    vault
        .put("pair_gw", &pair.entry().expect("written"))
        .expect("put");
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
        Kept::open(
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
        .1
        .starts_with("a router pair member's certificate was issued again and kept: "),
    );
}

#[test]
fn a_pair_member_is_given_no_certificate_where_none_is_issued_or_kept() {
    // Nothing kept -- a device vault in memory, this boot's alone -- and
    // no pair's authority in the vault: nothing given, said as critical,
    // and the internal CA's issued all the same.
    use atomos_vault::authority::{ENTRY, Root};

    let now = std::time::SystemTime::now();
    let mut vault = a_vault();
    let root = Root::made("office", "office.example.com", now).expect("a root");
    vault
        .put(ENTRY, &root.entry().expect("written"))
        .expect("put");
    let mut table = Table::default();
    table
        .read(
            "both",
            "issue\tatomos-time-serve.service\tnts.pem\tnts.key\tgw-a.office.example.com\n\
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
    let mut nothing = Kept::open(
        Place::Memory,
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("made")
    .0;
    let (issued, said) = issue::issued_or_kept(&table, &vault, &mut nothing, now, Periods::Short);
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
