// SPDX-License-Identifier: Apache-2.0

//! The device vault placed once its pool's mount has ended, not as the
//! keyring starts (the coordinator's K3 of 2026-12-30, roadmap M5.284):
//! opened where it is at that moment -- on its pool, or refused as not open,
//! never in memory in its place (D-20261230-0055, D-20261225-0413-3) -- at
//! the first question of the start's two units, over the keyring's real
//! socket. Who asks is the test itself, in whichever unit the test tells the
//! keyring the kernel says it is in.

#[path = "common/device.rs"]
mod device;
mod made;
mod standing;
#[path = "common/told.rs"]
mod told;

use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, mpsc};

use atomos_journal::message::keyring::KEYRING_CREDENTIAL_NOT_GIVEN;
use atomos_journal::notify::Systemd;
use atomos_journal::{Recorded, Recording, Sending};
use atomos_keyring::credentials::Table;
use atomos_keyring::decided::{self, Decider, Placing};
use atomos_keyring::device_vault::{self, Failure, Kept, Place, Refusal, Status};
use atomos_keyring::give::{self, Giver};
use atomos_keyring::issue::{self, Issued, Unissued};
use atomos_secret::Buffer;
use atomos_testkit::timeout::Timeout;
use atomos_vault::Vault;

use crate::device::asked_as_systemd;
use crate::made::opened_or_made;
use crate::standing::{a_vault, directory, processes, socket_in};
use crate::told::told;

/// The host key's entry, as the SSH module names it.
const HOST_KEY: &str = "ssh_host_ed25519_key";

/// The device vault a pool keeps in `at`, not placed yet, marking what it
/// holds in `marks` once it is.
fn unplaced(at: &Path, vault: &Vault, marks: &Path) -> Kept {
    Kept::unplaced(
        at.to_owned(),
        vault.device_vault_key().expect("a key"),
        Some(marks.to_owned()),
    )
}

/// A device vault on a pool at `at`, made and holding a host key, as a
/// start before kept it.
fn kept_before(at: &Path, vault: &Vault) {
    let (mut kept, _) = opened_or_made(
        Place::File(at.join(device_vault::FILE)),
        vault.device_vault_key().expect("a key"),
        vault,
        None,
    )
    .expect("made");
    kept.keep(&[(HOST_KEY, &Buffer::from(&b"the kept host key"[..]))])
        .expect("kept");
}

/// Verifies: D-20261230-0055, D-20261225-0413-3. Requirement: the
/// coordinator's K3 of 2026-12-30 -- a device vault a pool keeps holds,
/// gives, keeps and marks nothing until it is placed; placed, it is opened
/// where it is then: on its pool, opened where its file is there and left
/// to be told apart where it is not, nothing made; off its pool, refused as
/// not open, never kept in memory and never marked; a file there that does
/// not open, refused as unopened, nothing written over it; and it is placed
/// once. Technique: decision table over the directory on its pool or not,
/// and its file there, absent, or no device vault. Oracle: D-20261230-0055
/// -- "no start ever makes a new SSH host key where one was ever kept,
/// whatever fails" -- and Q-114, memory for a machine with no pool alone.
#[test]
fn a_device_vault_is_opened_where_it_is_as_it_is_placed_and_never_in_memory_in_its_place() {
    let temporary = directory("placed");
    let at = temporary.path();
    let vault = a_vault();

    // Not placed: nothing held, kept or marked.
    let marks = at.join("marks-unplaced");
    let mut kept = unplaced(at, &vault, &marks);
    assert!(kept.is_unplaced() && kept.place().is_none(), "{kept:?}");
    assert!(matches!(kept.shut(), Some(Failure::Unplaced { .. })));
    assert!(matches!(
        kept.keep(&[(HOST_KEY, &Buffer::from(&b"a new key"[..]))]),
        Err(Failure::Unplaced { .. })
    ));
    assert!(!kept.holds(HOST_KEY) && !marks.exists());
    assert!(format!("{kept:?}").contains("unplaced"), "{kept:?}");
    // Nothing made before it is placed: the record's word comes after.
    assert!(matches!(kept.make(), Err(Failure::Unplaced { .. })) && kept.is_unplaced());
    // Its verdict asked by a caller that did not place it: not open.
    let mut asked = unplaced(at, &vault, &at.join("marks-asked"));
    assert_eq!(
        asked.decide(),
        Err((
            Refusal::NotOpen {
                directory: at.to_owned()
            },
            true
        ))
    );

    // Off its pool -- the import failed, the dataset not mounted: not open,
    // never in memory, nothing marked; and placed once.
    assert!(kept.placed(|_| false, &vault));
    assert_eq!(
        kept.refusal(),
        Some(&Refusal::NotOpen {
            directory: at.to_owned()
        })
    );
    assert!(kept.place().is_none() && !marks.exists(), "{kept:?}");
    assert!(!kept.placed(|_| true, &vault), "placed once");
    assert!(kept.refusal().is_some());

    // What the keyring asks as it places: whether a directory is a ZFS
    // dataset, which `/proc` never is.
    assert!(!device_vault::on_a_pool(Path::new("/proc")));

    // On its pool, its file not there: to be told apart by the record's
    // word, nothing made.
    let marks = at.join("marks-undecided");
    let mut undecided = unplaced(at, &vault, &marks);
    assert!(undecided.placed(|_| true, &vault));
    assert!(undecided.is_undecided(), "{undecided:?}");
    assert!(!at.join(device_vault::FILE).exists());

    // On its pool, its file there: opened, what it kept held and marked.
    kept_before(at, &vault);
    let marks = at.join("marks-open");
    let mut open = unplaced(at, &vault, &marks);
    assert!(open.placed(|_| true, &vault));
    assert_eq!(
        open.place(),
        Some(&Place::File(at.join(device_vault::FILE)))
    );
    assert!(open.holds(HOST_KEY) && marks.join(HOST_KEY).exists());

    // A file there that is no device vault: refused as unopened, as it was.
    let other = at.join("other");
    std::fs::create_dir(&other).expect("a directory");
    std::fs::write(other.join(device_vault::FILE), "no device vault").expect("written");
    let marks = at.join("marks-unopened");
    let mut unopened = unplaced(&other, &vault, &marks);
    assert!(unopened.placed(|_| true, &vault));
    assert!(
        matches!(unopened.refusal(), Some(Refusal::Unopened { path, .. }) if path == &other.join(device_vault::FILE)),
        "{unopened:?}"
    );
    assert_eq!(
        std::fs::read_to_string(other.join(device_vault::FILE)).expect("there"),
        "no device vault"
    );
    assert!(!marks.exists());
}

/// Verifies: REQ-VAULT-372; decision 0082, D-20270101-1108-6. Requirement:
/// the coordinator's ruling of 2027-01-01 23:42 -- a device vault an
/// earlier development build wrote, ended by its seal, is refused as it is
/// placed, its file left byte for byte as it was, nothing made in its place
/// and nothing marked, and said once: which file, and that the machine is
/// to be installed again -- never the remedy of reading it with the build
/// that wrote it, which no start can follow. Technique: state transition
/// -- placed, its verdict asked twice, its making asked. Oracle: the
/// ruling's words, the catalogue message's beside them, and the file's
/// bytes.
#[test]
fn a_device_vault_an_earlier_build_wrote_is_refused_and_left_as_it_is() {
    let temporary = directory("former");
    let at = temporary.path();
    let vault = a_vault();
    kept_before(at, &vault);
    let file = at.join(device_vault::FILE);
    let tagged = std::fs::read_to_string(&file).expect("written");
    let (lines, _tag) = tagged
        .trim_end_matches('\n')
        .rsplit_once('\n')
        .expect("its lines and its tag");
    // As a build before the change ended it: its 28 bytes of seal.
    let former = format!("{lines}\nsealed {}\n", "A".repeat(38));
    std::fs::write(&file, &former).expect("written as before");

    let marks = at.join("marks-former");
    let mut kept = unplaced(at, &vault, &marks);
    assert!(kept.placed(|_| true, &vault));
    let Some(Refusal::Unopened { path, why }) = kept.refusal().cloned() else {
        panic!("not refused as unopened: {kept:?}");
    };
    assert_eq!(path, file);
    assert!(
        why.contains(&format!("the device vault at {}", file.display()))
            && why.contains("is to be installed again")
            && why.contains("decision 0082")
            && !why.contains("read its entries"),
        "{why}"
    );
    let refusal = kept.refusal().cloned().expect("refused");
    // The catalogue's words beside it say the same: an earlier build among
    // the causes, and no start as its remedy -- installing the machine again.
    let message = refusal.message();
    assert!(
        message
            .explanation
            .contains("a development build of atomos before 2027-01-01"),
        "{}",
        message.explanation
    );
    assert!(
        message
            .remedy
            .contains("an earlier development build wrote is mended by no start")
            && message.remedy.contains("install the machine again"),
        "{}",
        message.remedy
    );
    assert_eq!(kept.decide(), Err((refusal.clone(), true)), "said once");
    assert_eq!(kept.decide(), Err((refusal, false)), "and not again");
    assert!(kept.make().is_err() && !kept.holds(HOST_KEY) && !marks.exists());
    assert_eq!(
        std::fs::read_to_string(&file).expect("there"),
        former,
        "left byte for byte"
    );
}

/// What a keyring at a socket named `name` in `at` -- opened as `open` --
/// answers, its device vault `kept` placed by `pooled`, the test standing
/// in `unit`: the socket, the socket systemd is told the keyring's status
/// on, the device vault, and the keyring's one status as it stands, which
/// NetworkManager's agent tells too.
fn serving(
    (at, open): (&Path, &std::fs::File),
    name: &str,
    (kept, vault, pooled): (Kept, Vault, fn(&Path) -> bool),
    unit: &str,
) -> (PathBuf, UnixDatagram, Arc<Mutex<Kept>>, Arc<Mutex<Status>>) {
    let socket = socket_in(open, name);
    let listener = UnixListener::bind(&socket).expect("bound");
    let notify = socket_in(open, &format!("{name}-told"));
    let told = UnixDatagram::bind(&notify).expect("a notify socket");
    told.set_nonblocking(true).expect("told without waiting");
    let processes = at.join(format!("{name}-proc"));
    atomos_testkit::peers::placed(
        &processes,
        std::process::id(),
        &format!("/system.slice/{unit}"),
    );
    let kept = Arc::new(Mutex::new(kept));
    let standing = Arc::new(Mutex::new(Status::new(
        kept.lock().expect("the device vault").status(1),
    )));
    let decider = Decider {
        status: Arc::clone(&standing),
        kept: Arc::clone(&kept),
        processes,
        entries: 1,
        systemd: Systemd {
            socket: Some(notify.display().to_string()),
            watchdog: None,
        },
        placing: Placing {
            vault: Arc::new(vault),
            table: Table::default(),
            issued: Arc::new(RwLock::new(Issued::default())),
            unissued: Vec::new(),
            pooled,
        },
    };
    std::thread::spawn(move || {
        decided::serve(&listener, &decider, &mut Recording::default());
    });
    (socket, told, kept, standing)
}

/// Verifies: D-20261230-0055, REQ-VAULT-345. Requirement: the coordinator's
/// K3 of 2026-12-30 with decisions-r36 R36-2 -- the device vault is placed
/// at the first question of the start's two units, each ordered after the
/// job of its mount, and of no other: where the pool did not appear -- its
/// import failed, its record saying the vault was made -- the gate finds
/// it not open and refused, nothing kept in memory, no marks, so that the
/// unit that makes the SSH host key, conditioned on the marks' directory,
/// makes none, and the SSH server is held; where the pool is there, the
/// record's word finds the host key kept before, marked, and systemd is
/// told the keyring's status anew. Technique: state transition over a
/// start's questions, and the breaker: a placement in memory after a
/// failed import would mark and give the device vault, which this refuses.
/// Oracle: D-20261230-0055 ("no start ever makes a new SSH host key where
/// one was ever kept, whatever fails") and `vault:device_vault_kept`, the
/// status it reads.
#[test]
fn the_start_s_units_place_the_device_vault_and_a_pool_not_there_makes_no_host_key() {
    let temporary = directory("placing");
    let at = temporary.path();
    let open = std::fs::File::open(at).expect("the directory opened");

    // The pool did not appear: another unit asks first and places nothing;
    // the gate finds it not open, said by its name, and no marks.
    let vault = a_vault();
    let marks = at.join("marks-lost-pool");
    let pool = at.join("pool-not-there");
    let kept = unplaced(&pool, &vault, &marks);
    let (socket, status, kept, _) = serving(
        (at, &open),
        "gate",
        (kept, vault, |_| false),
        "sshd-keygen.service",
    );
    assert!(
        decided::ask(&socket, decided::KEPT)
            .expect("answered")
            .is_err()
    );
    assert!(kept.lock().expect("the device vault").is_unplaced());
    drop(status);
    let vault = a_vault();
    let kept = unplaced(&pool, &vault, &marks);
    let (socket, status, kept, _) = serving(
        (at, &open),
        "gate-own",
        (kept, vault, |_| false),
        decided::KEPT_UNIT,
    );
    let refused = decided::ask(&socket, decided::KEPT)
        .expect("answered")
        .expect_err("not open");
    assert_eq!(
        refused.why,
        Refusal::NotOpen {
            directory: pool.clone()
        }
        .to_string()
    );
    let held = kept.lock().expect("the device vault");
    assert!(held.place().is_none() && !held.holds(HOST_KEY), "{held:?}");
    drop(held);
    assert!(!marks.exists(), "no marks: the host key's maker is skipped");
    assert_eq!(
        told(&status),
        [
            "STATUS=The vault is open, 1 entries; the device vault is refused at this start \
             [keyring-device-vault-not-open], and what takes from it is held"
        ]
    );

    // The pool there, its record saying the vault made: the record's unit
    // places it, and finds the host key kept before, marked.
    let vault = a_vault();
    let on_its_pool = at.join("pool");
    std::fs::create_dir(&on_its_pool).expect("a directory");
    kept_before(&on_its_pool, &vault);
    let marks = at.join("marks-pool");
    let kept = unplaced(&on_its_pool, &vault, &marks);
    let (socket, status, kept, standing) = serving(
        (at, &open),
        "record",
        (kept, vault, |_| true),
        decided::RECORD_UNIT,
    );
    assert_eq!(
        decided::ask(&socket, decided::LOST).expect("answered"),
        Ok(decided::KEPT.to_owned())
    );
    assert!(kept.lock().expect("the device vault").holds(HOST_KEY));
    assert!(marks.join(HOST_KEY).exists());
    assert_eq!(
        told(&status),
        ["STATUS=The vault is open, 1 entries, and 1 kept on this machine"]
    );
    // The one status NetworkManager's agent tells each time it is taken is
    // the placement's, never the start's "waits for its pool".
    assert_eq!(
        standing.lock().expect("the status").whole(),
        "The vault is open, 1 entries, and 1 kept on this machine"
    );
}

/// Verifies: decision 0128 F11. Requirement: the coordinator's K3 of
/// 2026-12-30 -- where a pair member was issued no certificate as the
/// keyring started, and the device vault that keeps the one before is not
/// placed yet, the watch starts with the keyring, so that the certificate
/// given from the device vault once it is placed is issued again once the
/// authority can; nothing to watch, nothing watched. Technique: decision
/// table over the device vault placed or not and a member unissued or
/// not. Oracle: `Issued::watched`, what a start that found the device
/// vault open would have watched.
#[test]
fn a_member_unissued_before_the_device_vault_is_placed_is_watched_from_the_start() {
    let issued = Issued::default();
    assert!(!issued.watched());
    let member = [Unissued {
        unit: "atomos-kea@lan.service".to_owned(),
        why: "the authority is not there".to_owned(),
    }];
    assert!(issue::watched_from_the_start(&issued, true, &member));
    assert!(!issue::watched_from_the_start(&issued, false, &member));
    assert!(!issue::watched_from_the_start(&issued, true, &[]));
}

/// Verifies: D-20261225-0413-3, REQ-VAULT-344. Requirement: the
/// coordinator's ruling of 2026-12-29 -- a device vault refused for a
/// cause of its own is never taken for lost: where the record's unit,
/// its record holding the device vault made, places it off its pool, or
/// on its pool with a file there that does not open, it is answered the
/// refusal, so that it says nothing of the device vault as not there.
/// Technique: equivalence partitioning over the causes a placement
/// refuses for. Oracle: the refusal the gate says, as the keyring words it.
#[test]
fn a_device_vault_refused_as_it_is_placed_is_never_answered_lost() {
    let temporary = directory("refused");
    let at = temporary.path();
    let open = std::fs::File::open(at).expect("the directory opened");
    let unopened = at.join("a-pool-holding-no-device-vault");
    std::fs::create_dir(&unopened).expect("a directory");
    std::fs::write(unopened.join(device_vault::FILE), "no device vault").expect("written");
    for (name, directory, pooled) in [
        (
            "off-its-pool",
            at.join("not-there"),
            (|_| false) as fn(&Path) -> bool,
        ),
        ("unopened", unopened, |_| true),
    ] {
        let vault = a_vault();
        let kept = unplaced(&directory, &vault, &at.join(format!("marks-{name}")));
        let (socket, _, kept, _) = serving(
            (at, &open),
            name,
            (kept, vault, pooled),
            decided::RECORD_UNIT,
        );
        let refused = decided::ask(&socket, decided::LOST)
            .expect("answered")
            .expect_err("refused, not lost");
        let held = kept.lock().expect("the device vault");
        let refusal = held.refusal().expect("refused");
        assert!(
            !matches!(refusal, Refusal::Lost { .. }),
            "{name}: {refusal:?}"
        );
        assert_eq!(refused.why, refusal.to_string(), "{name}");
    }
}

/// Verifies: decision 0128 F11. Requirement: the coordinator's K3 of
/// 2026-12-30 -- a pair member issued no certificate as the keyring
/// started, whose device vault is refused as it is placed, is said given
/// none, as critical, as a start that found the device vault refused said
/// it: the placement says what it could not give, never nothing.
/// Technique: error guessing -- the pair's authority not there and the
/// pool not there. Oracle: the keyring's journal by its catalogue message.
#[test]
fn a_member_unissued_where_the_device_vault_is_refused_as_it_is_placed_is_said_given_none() {
    let temporary = directory("given-none");
    let at = temporary.path();
    let vault = a_vault();
    let mut table = Table::default();
    table
        .read(
            "kea-lan",
            "peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    let (issued, _, unissued) = issue::issued_at_start(
        &table,
        &vault,
        std::time::SystemTime::now(),
        atomos_keyring::periods::Periods::Shipped,
    );
    assert_eq!(unissued.len(), 1, "{unissued:?}");
    let kept = Mutex::new(unplaced(&at.join("not-there"), &vault, &at.join("marks")));
    let placing = Placing {
        vault: Arc::new(vault),
        table,
        issued: Arc::new(RwLock::new(issued)),
        unissued,
        pooled: |_| false,
    };
    let mut heard = Recording::default();
    decided::placed(&placing, &kept, &mut heard);
    assert!(kept.lock().expect("the device vault").refusal().is_some());
    assert_eq!(
        heard.said(),
        [atomos_journal::message::keyring::KEYRING_PAIR_CERTIFICATE_NONE.id],
        "{heard:?}"
    );
    assert_eq!(
        heard.entries[0].priority,
        atomos_journal::Priority::Critical
    );
}

/// Verifies: decision 0128 F11, REQ-VAULT-345. Requirement: the
/// coordinator's K3 of 2026-12-30 -- a pair member's certificate not
/// issued at this start, asked for before the device vault that keeps the
/// one before is placed, is refused as the device vault is, not placed
/// yet, never as one the keyring cannot issue: the member's unit is given
/// it once it asks after the placement. Technique: error guessing -- Kea
/// asking first. Oracle: the keyring's journal, by the cause it names.
#[test]
fn a_pair_member_asking_before_the_device_vault_is_placed_is_refused_as_not_placed() {
    let temporary = directory("member");
    let at = temporary.path();
    let open = std::fs::File::open(at).expect("the directory opened");
    let socket = socket_in(&open, "give");
    let vault = Arc::new(a_vault());
    let mut table = Table::default();
    table
        .read(
            "kea-lan",
            "peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\tfailover-authority.pem\t\
             pair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    let kept = Kept::unplaced(
        at.join("pool"),
        vault.device_vault_key().expect("a key"),
        None,
    );
    let listener = UnixListener::bind(&socket).expect("bound");
    let giver = Giver {
        table,
        vault: Arc::clone(&vault),
        kept: Arc::new(Mutex::new(kept)),
        issued: Arc::new(RwLock::new(Issued::default())),
        user: atomos_syscall::process::getuid().as_raw(),
        processes: processes(at, Some("atomos-kea@lan.service")),
    };
    let (sender, heard) = mpsc::channel::<Recorded>();
    std::thread::spawn(move || give::serve(&listener, &giver, &mut Sending(sender)));
    assert_eq!(
        asked_as_systemd(&socket, "atomos-kea@lan.service", "failover.pem"),
        b""
    );
    let said = heard
        .recv_timeout(Timeout::Answer.duration())
        .expect("the keyring said why");
    assert_eq!(
        said.message.map(|message| message.id),
        Some(KEYRING_CREDENTIAL_NOT_GIVEN.id),
        "{said:?}"
    );
    assert!(
        said.text.contains("is not placed yet") && !said.text.contains("was not issued"),
        "{}",
        said.text
    );
}
