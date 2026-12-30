// SPDX-License-Identifier: Apache-2.0

//! An administrator's give-up of a device vault refused as lost or not made
//! (decision 0033 as amended 2026-12-28, the coordinator's word of
//! 2026-12-29; D-20261225-0413-3), held to what the keyring answers its
//! carrier over the real socket, and to what it records before anything is
//! changed.

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock, mpsc};

use atomos_journal::entry::Entry;
use atomos_journal::message::keyring::{
    KEYRING_DEVICE_VAULT_GIVEN_UP, KEYRING_DEVICE_VAULT_GIVEN_UP_UNFINISHED,
    KEYRING_DEVICE_VAULT_MADE, KEYRING_DEVICE_VAULT_WRITE_UNFINISHED,
};
use atomos_journal::notify::Systemd;
use atomos_journal::{Journal, Priority, Recorded, Recording, Sending};
use atomos_keyring::credentials::Table;
use atomos_keyring::decided::{self, Decider, Unanswered};
use atomos_keyring::device_vault::{self, Kept, Place, Refusal, Ungiven};
use atomos_keyring::issue::{self, Issued};
use atomos_keyring::periods::Periods;
use atomos_vault::Vault;
use atomos_vault::administrator::PrivateKey;
use atomos_vault::given_up::{Anew, Asked, Forfeit, Given, Id, Kind, Request, Signed, Statement};

use super::{a_vault, directory, processes, socket_in, table};

/// The instance of the give-up's carrier a test stands for, as systemd
/// names one it started for a connection.
const FORFEIT_CARRIER: &str = "atomos-device-vault-given-up@3-4321-0.service";

/// The administrator's key every request here is signed with.
fn forfeiting_key() -> &'static PrivateKey {
    static KEY: OnceLock<PrivateKey> = OnceLock::new();
    KEY.get_or_init(|| PrivateKey::generate().expect("a key"))
}

/// The request to give up the device vault the keyring gave `vault`,
/// signed by [`forfeiting_key`].
fn signed_for(vault: Id) -> Signed {
    Forfeit {
        machine: "gw".to_owned(),
        vault,
    }
    .signed(forfeiting_key())
    .expect("signed")
}

/// What the carrier asks for the administrator `ada`: `asked`, as the
/// receiver writes it, its last newline left to [`decided::ask`].
fn carried_as(asked: Asked) -> String {
    let written = Request {
        asked,
        administrator: "ada".to_owned(),
    }
    .written();
    written.trim_end_matches('\n').to_owned()
}

/// Who answers the device vault `kept` -- `vault`'s, with `table` and
/// `issued` -- the mount table `mounts`, for a process in the unit
/// `processes` says.
fn decider_of(
    (kept, vault, table, issued): (Kept, Vault, Table, Issued),
    mounts: &Path,
    processes: PathBuf,
) -> Decider {
    Decider {
        status: Arc::new(Mutex::new(kept.status(1))),
        kept: Arc::new(Mutex::new(kept)),
        processes,
        entries: 1,
        systemd: Systemd {
            socket: None,
            watchdog: None,
        },
        vault: Arc::new(vault),
        table,
        issued: Arc::new(RwLock::new(issued)),
        mounts: mounts.to_owned(),
    }
}

/// A keyring answering at `name` in `at`, for a process in `unit`, as
/// [`decider_of`] answers: its socket, and what it says, heard as it is
/// said.
fn forfeiting_keyring(
    (at, name): (&Path, &str),
    unit: &str,
    held: (Kept, Vault, Table, Issued),
    mounts: &Path,
) -> (PathBuf, mpsc::Receiver<Recorded>) {
    let open = std::fs::File::open(at).expect("the directory opened");
    let socket = socket_in(&open, name);
    let listener = UnixListener::bind(&socket).expect("bound");
    let decider = decider_of(
        held,
        mounts,
        processes(&at.join(format!("{name}-processes")), Some(unit)),
    );
    let (heard, hearing) = mpsc::channel();
    std::thread::spawn(move || decided::serve(&listener, &decider, &mut Sending(heard)));
    // Held open for as long as the test: the socket's path is the
    // directory's descriptor.
    std::mem::forget(open);
    (socket, hearing)
}

/// A vault holding the authority of the pair `gw`, a table that keeps the
/// host key and names one pair member, and that member's certificates
/// issued `now`.
fn paired_at(now: std::time::SystemTime) -> (Vault, Table, Issued) {
    use atomos_vault::authority::Root;

    let mut vault = a_vault();
    let authority = Root::made("office pair gw", "office.example.com", now).expect("a root");
    vault
        .put("pair_gw", &authority.entry().expect("written"))
        .expect("put");
    let mut table = Table::default();
    table
        .read(
            "test",
            "keep\tsshd-keygen.service\tssh_host_ed25519_key\n\
             peer\tatomos-kea@lan.service\tfailover.pem\tfailover.key\t\
             failover-authority.pem\tpair_gw\tgw-a.lan.office.example.com\n",
        )
        .expect("a table");
    let issued = issue::issued(&table, &vault, now, Periods::Shipped).expect("issued");
    (vault, table, issued)
}

/// The device vault at `file`, which the record's word said lost and the
/// gate then asked: refused as lost.
fn lost_at(file: &Path, vault: &Vault, marks: Option<PathBuf>) -> Kept {
    let mut kept = Kept::open(
        Place::File(file.to_owned()),
        vault.device_vault_key().expect("a key"),
        vault,
        marks,
    )
    .expect("undecided");
    assert!(!kept.lost());
    assert!(kept.decide().is_err());
    kept
}

/// Verifies: D-20261225-0413-3, decision 0033 as amended 2026-12-28 and the
/// coordinator's word of 2026-12-29, REQ-VAULT-348, REQ-VAULT-350,
/// REQ-VAULT-358. Technique: state transition over the act's order --
/// stated with its id, a request for another id refused, given up, recorded
/// first, its request kept, made, the pair members kept -- from a device
/// vault lost, and the same request asked again once it is open. Oracle:
/// specification (the brief's act and the coordinator's word): what is lost
/// is said by name before anything changes, the act is recorded with the
/// signer's key, the id and the time before the device vault is made anew,
/// the signed request is kept beside it, a request is good once, and an
/// open device vault is never given up.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the act in its order, each step asserted where it happens, on one device vault"
)]
fn an_administrator_gives_up_a_lost_device_vault_by_a_signed_request_once() {
    let temporary = directory("given-up");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let marks = at.join("marks");
    let (vault, table, issued) = paired_at(std::time::SystemTime::now());
    let kept = lost_at(&file, &vault, Some(marks.clone()));
    let peer = table.peers().next().expect("a pair member");
    let pair_names = issue::kept_names(&peer);
    // The mount table the act's record reads the pool from.
    let mounts = at.join("mountinfo");
    std::fs::write(
        &mounts,
        format!(
            "70 1 0:50 / {} rw,relatime shared:40 - zfs data/atomos-keyring rw,xattr\n",
            at.display()
        ),
    )
    .expect("a mount table");
    let (socket, hearing) = forfeiting_keyring(
        (at, "carrier"),
        FORFEIT_CARRIER,
        (kept, vault, table, issued),
        &mounts,
    );
    let ask = |question: &str| decided::ask(&socket, question).expect("the keyring answered");

    // Stated: the loss, its id at this start, and every entry the tables
    // have it keep, by name.
    let stated = Statement::read(&format!(
        "{}\n",
        ask(&carried_as(Asked::Statement)).expect("stated")
    ))
    .expect("a statement");
    let mut given = vec![Given {
        name: "ssh_host_ed25519_key".to_owned(),
        anew: Anew::MadeBy("sshd-keygen.service".to_owned()),
    }];
    given.extend(pair_names.iter().map(|name| Given {
        name: name.clone(),
        anew: Anew::Issued,
    }));
    assert_eq!(
        stated,
        Statement {
            kind: Kind::Lost,
            place: file.clone(),
            vault: stated.vault,
            given,
        }
    );
    // Asked again, the same id: it is the device vault's at this start.
    let again = Statement::read(&format!(
        "{}\n",
        ask(&carried_as(Asked::Statement)).expect("stated")
    ))
    .expect("a statement");
    assert_eq!(again.vault, stated.vault);
    // And nothing changed by it.
    assert!(!file.exists() && !marks.exists());

    // A request for another id -- another start's, another machine's --
    // gives nothing up.
    let other = Id::drawn().expect("an id");
    let refused = ask(&carried_as(Asked::GiveUp(signed_for(other)))).expect_err("refused");
    assert!(
        refused.why.contains(&format!(
            "the request names the device vault {other}, and this"
        )),
        "{}",
        refused.why
    );
    assert!(!file.exists());
    assert!(
        !at.join(format!("{}{other}", decided::KEPT_REQUEST))
            .exists()
    );

    // Given up: recorded first, the request kept, made anew, empty, its
    // marks' directory made -- what the path unit that starts the held
    // units watches -- and the pair members' certificates kept in it.
    let signed = signed_for(stated.vault);
    let request = carried_as(Asked::GiveUp(signed.clone()));
    assert_eq!(ask(&request), Ok("given-up".to_owned()));
    assert!(file.exists() && marks.is_dir());
    for name in &pair_names {
        assert!(marks.join(name).exists(), "{name} kept, and marked");
    }
    assert!(!marks.join("ssh_host_ed25519_key").exists());
    let kept_at = at.join(format!("{}{}", decided::KEPT_REQUEST, stated.vault));
    assert_eq!(
        std::fs::read_to_string(&kept_at).expect("the request kept"),
        signed.written()
    );
    let heard: Vec<Recorded> = hearing.try_iter().collect();
    let said: Vec<_> = heard
        .iter()
        .map(|entry| (entry.priority, entry.message.map(|message| message.name)))
        .collect();
    assert_eq!(
        said[..2],
        [
            (Priority::Notice, Some(KEYRING_DEVICE_VAULT_GIVEN_UP.name)),
            (Priority::Info, Some(KEYRING_DEVICE_VAULT_MADE.name)),
        ],
        "{heard:?}"
    );
    let record = &heard[0].text;
    let fingerprint = forfeiting_key().public().expect("public").fingerprint();
    for part in [
        format!(
            "ada gives up the device vault {} at {} on the pool data, refused at this start as \
             lost, by a request signed with the key {fingerprint} at ",
            stated.vault,
            file.display()
        ),
        format!("The signed request is kept at {}", kept_at.display()),
    ] {
        assert!(record.contains(&part), "{record}");
    }
    assert!(heard[0].audit, "the record is said whole");
    assert!(
        heard[1]
            .text
            .contains("is made anew, empty, in place of the one an administrator gave up"),
        "{}",
        heard[1].text
    );

    // Once open, it is never given up again -- the same request least of
    // all -- nor stated.
    let written = std::fs::read(&file).expect("the device vault");
    for question in [request, carried_as(Asked::Statement)] {
        let refused = ask(&question).expect_err("refused");
        assert!(
            refused
                .why
                .contains("is open, and an open device vault is never given up"),
            "{}",
            refused.why
        );
    }
    assert_eq!(std::fs::read(&file).expect("the device vault"), written);
    assert_eq!(
        std::fs::read_to_string(&kept_at).expect("the request kept"),
        signed.written()
    );
}

/// Verifies: D-20261225-0413-3, decision 0033 as amended 2026-12-28,
/// REQ-VAULT-348, REQ-VAULT-349. Technique: decision table over the
/// device vault's states the act meets -- not made (given up), not known,
/// not open, not yet told apart, put back by hand (each refused) -- and over
/// who asks what: the carrier a word it does not ask by, another unit the
/// carrier's question. Oracle: specification: a device vault is given up
/// where it is lost or not made and nowhere else, by the carrier alone,
/// and a refusal changes nothing; one not known is never taken for lost.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one row of the decision table after another, each a keyring of its own"
)]
fn a_device_vault_not_made_is_given_up_and_none_but_one_lost_or_not_made() {
    let temporary = directory("not-given-up");
    let at = temporary.path();
    let vault = a_vault();
    let mounts = at.join("no-mounts");
    let keyring = |name: &str, unit: &str, kept: Kept| {
        forfeiting_keyring(
            (at, name),
            unit,
            (kept, a_vault(), table(), Issued::default()),
            &mounts,
        )
    };
    let refused_with = |socket: &Path, question: &str, why: &str| {
        let refused = decided::ask(socket, question)
            .expect("answered")
            .expect_err("refused");
        assert!(refused.why.contains(why), "{question}: {}", refused.why);
    };
    let statement = carried_as(Asked::Statement);

    // Not made at this start: given up too, and made at once.
    let not_made_at = at.join("not-made");
    let not_made = Kept::refused(
        Refusal::NotMade {
            path: not_made_at.clone(),
            why: "no room".to_owned(),
        },
        None,
    );
    // A socket of its own name: one named as the file would be the file
    // there, which the keyring refuses as put back.
    let (socket, _heard) = keyring("asked-not-made", FORFEIT_CARRIER, not_made);
    let stated = Statement::read(&format!(
        "{}\n",
        decided::ask(&socket, &statement)
            .expect("answered")
            .expect("stated")
    ))
    .expect("a statement");
    assert_eq!(stated.kind, Kind::NotMade);
    assert_eq!(
        decided::ask(
            &socket,
            &carried_as(Asked::GiveUp(signed_for(stated.vault)))
        )
        .expect("answered"),
        Ok("given-up".to_owned())
    );
    assert!(not_made_at.exists());

    // Not known, not open, not yet told apart, put back by hand: refused,
    // each saying why, nothing written.
    let file = at.join(device_vault::FILE);
    let not_known = Kept::refused(Refusal::NotKnown { path: file.clone() }, None);
    let (socket, _heard) = keyring("not-known", FORFEIT_CARRIER, not_known);
    refused_with(
        &socket,
        &statement,
        "is not known at this start -- the machine's storage said nothing about it --, and \
         one not known is never given up",
    );
    let elsewhere = at.join("elsewhere");
    let not_open = Kept::refused(
        Refusal::NotOpen {
            directory: elsewhere.clone(),
        },
        None,
    );
    let (socket, _heard) = keyring("not-open", FORFEIT_CARRIER, not_open);
    refused_with(
        &socket,
        &statement,
        "is not on its pool, so what it keeps may be there still",
    );
    let undecided = Kept::open(
        Place::File(file.clone()),
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("undecided");
    let (socket, _heard) = keyring("undecided", FORFEIT_CARRIER, undecided);
    refused_with(
        &socket,
        &statement,
        "this start has not yet said whether it is made or lost",
    );
    assert!(!file.exists() && !elsewhere.exists());
    let back = at.join("back");
    std::fs::write(&back, b"put back").expect("a file put back");
    let put_back = Kept::refused(Refusal::Lost { path: back.clone() }, None);
    let (socket, _heard) = keyring("put-back", FORFEIT_CARRIER, put_back);
    refused_with(
        &socket,
        &statement,
        "is there again since this start found it not there: start the machine again",
    );
    assert_eq!(std::fs::read(&back).expect("the file"), b"put back");
    // Open, though it lives in memory alone: refused all the same.
    let mut in_memory = Kept::open(
        Place::Memory,
        vault.device_vault_key().expect("a key"),
        &vault,
        None,
    )
    .expect("made empty");
    assert_eq!(
        in_memory.forfeitable(),
        Err(Ungiven::Open {
            path: PathBuf::from("memory")
        })
    );

    // The carrier saying nothing it asks by; another unit asking its
    // question: refused, the device vault lost as it was.
    let lost = Kept::refused(Refusal::Lost { path: file.clone() }, None);
    let (socket, _heard) = keyring("junk", FORFEIT_CARRIER, lost);
    for question in ["make", "give-up ada", "forget ada"] {
        refused_with(
            &socket,
            question,
            &format!("{FORFEIT_CARRIER} asked nothing a device vault is asked"),
        );
    }
    let lost = Kept::refused(Refusal::Lost { path: file.clone() }, None);
    let (socket, _heard) = keyring("record-unit", decided::RECORD_UNIT, lost);
    refused_with(
        &socket,
        &statement,
        "atomos-device-vault-record.service may not say \"statement ada\"",
    );
    assert!(!file.exists());
}

/// A journal that hears every entry and writes none an act waits on.
#[derive(Default)]
struct Unwritten(Recording);

impl Journal for Unwritten {
    fn record(&mut self, entry: &Entry<'_>) {
        self.0.record(entry);
    }

    fn written(&mut self, _: &Entry<'_>) -> std::io::Result<()> {
        Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
    }
}

/// A journal that hears every entry, and puts a file back at `0` as the
/// entry an act waits on is written: a device vault's file put back by hand
/// while its give-up is recorded.
struct PutBackOnRecord(PathBuf, Recording);

impl Journal for PutBackOnRecord {
    fn record(&mut self, entry: &Entry<'_>) {
        self.1.record(entry);
    }

    fn written(&mut self, entry: &Entry<'_>) -> std::io::Result<()> {
        std::fs::write(&self.0, b"put back")?;
        self.1.written(entry)
    }
}

/// Verifies: decision 0033 as amended 2026-12-28 and the coordinator's word of
/// 2026-12-29, REQ-VAULT-358. Technique: fault injection -- the record of the
/// act not written, the signed request not kept, and the device vault's
/// file put back while the act is recorded. Oracle: the coordinator's word:
/// who gave the device vault up and when is never silent; where the record
/// cannot be written nothing is given up -- and where the request cannot be
/// kept, or the file is there again, nothing either, said: the device vault
/// stays refused as it was, its id the same.
#[test]
fn nothing_is_given_up_where_its_record_or_its_request_cannot_be_written() {
    let temporary = directory("unrecorded");
    let at = temporary.path();
    let mounts = at.join("no-mounts");
    let file = at.join(device_vault::FILE);
    let mut kept = Kept::refused(Refusal::Lost { path: file.clone() }, None);
    let decider = decider_of(
        (
            Kept::refused(Refusal::Lost { path: file.clone() }, None),
            a_vault(),
            table(),
            Issued::default(),
        ),
        &mounts,
        at.join("no-processes"),
    );
    let (_, _, id) = kept.forfeitable().expect("forfeitable");
    let request = |vault| Request {
        asked: Asked::GiveUp(signed_for(vault)),
        administrator: "ada".to_owned(),
    };
    let mut unwritten = Unwritten::default();
    let refused =
        decided::forfeited(&request(id), &decider, &mut kept, &mut unwritten).expect_err("refused");
    assert!(matches!(refused, Unanswered::Unrecorded(_)), "{refused:?}");
    assert_eq!(unwritten.0.of(&KEYRING_DEVICE_VAULT_GIVEN_UP).len(), 0);
    assert_eq!(kept.refusal(), Some(&Refusal::Lost { path: file.clone() }));
    assert_eq!(kept.forfeitable().expect("forfeitable").2, id);
    assert_eq!(std::fs::read_dir(at).expect("read").count(), 0);

    // Its directory gone: the request is not kept, and nothing given up.
    let gone = at.join("gone").join(device_vault::FILE);
    let mut kept = Kept::refused(Refusal::Lost { path: gone.clone() }, None);
    let (_, _, id) = kept.forfeitable().expect("forfeitable");
    let mut heard = Recording::default();
    let refused =
        decided::forfeited(&request(id), &decider, &mut kept, &mut heard).expect_err("refused");
    assert!(matches!(refused, Unanswered::Unkept { .. }), "{refused:?}");
    assert_eq!(
        heard.said(),
        [
            KEYRING_DEVICE_VAULT_GIVEN_UP_UNFINISHED.name,
            KEYRING_DEVICE_VAULT_GIVEN_UP.name,
            KEYRING_DEVICE_VAULT_GIVEN_UP_UNFINISHED.name,
        ]
    );
    assert_eq!(kept.refusal(), Some(&Refusal::Lost { path: gone }));
    assert_eq!(kept.forfeitable().expect("forfeitable").2, id);

    // Its file put back by hand while the act is recorded: recorded, its
    // request kept, and nothing given up, said; the file as it was put back.
    let mut kept = Kept::refused(Refusal::Lost { path: file.clone() }, None);
    let (_, _, id) = kept.forfeitable().expect("forfeitable");
    let mut putting_back = PutBackOnRecord(file.clone(), Recording::default());
    let refused = decided::forfeited(&request(id), &decider, &mut kept, &mut putting_back)
        .expect_err("refused");
    assert!(
        matches!(
            &refused,
            Unanswered::Ungiven(Ungiven::Back { path }) if path == &file
        ),
        "{refused:?}"
    );
    assert_eq!(
        putting_back.1.said().last(),
        Some(&KEYRING_DEVICE_VAULT_GIVEN_UP_UNFINISHED.name)
    );
    assert_eq!(std::fs::read(&file).expect("the file"), b"put back");
    assert_eq!(kept.refusal(), Some(&Refusal::Lost { path: file }));
}

/// Verifies: D-20261225-0413-3, decision 0033 as amended 2026-12-28 and the
/// coordinator's word of 2026-12-29, REQ-VAULT-349, REQ-VAULT-358.
/// Technique: state transition over a give-up whose making fails -- lost,
/// and not made -- and the request asked again after; and fault injection
/// over the act whose making fails, its file a name longer than the file
/// system takes. Oracle: the review's finding: a loss stays the loss it is
/// where the making after a give-up fails, never said to be a device vault
/// never made, and the act is answered and said as unfinished; and the
/// coordinator's word: the request is used up, so it gives nothing up
/// again.
#[test]
fn a_making_that_fails_after_the_give_up_leaves_its_refusal_and_uses_its_request_up() {
    let temporary = directory("unmade-anew");
    let at = temporary.path();
    let vault = a_vault();
    let gone = at.join("gone").join(device_vault::FILE);
    for refusal in [
        Refusal::Lost { path: gone.clone() },
        Refusal::NotMade {
            path: gone.clone(),
            why: "no room".to_owned(),
        },
    ] {
        let mut kept = Kept::refused(refusal.clone(), None);
        let (_, _, id) = kept.forfeitable().expect("forfeitable");
        let key = || vault.device_vault_key().expect("a key");
        assert_eq!(kept.give_up(id, key()), Ok(refusal.clone()));
        assert!(kept.make().is_err());
        match (&refusal, kept.refusal()) {
            (Refusal::Lost { .. }, Some(Refusal::Lost { path })) => assert_eq!(path, &gone),
            (Refusal::NotMade { .. }, Some(Refusal::NotMade { path, why })) => {
                assert_eq!(path, &gone);
                assert_ne!(why, "no room");
            }
            (given_up, now) => panic!("{given_up:?} given up, and refused as {now:?}"),
        }
        let (_, _, anew) = kept.forfeitable().expect("forfeitable");
        assert_ne!(anew, id);
        assert_eq!(kept.give_up(id, key()), Err(Ungiven::Other { asked: id }));
        assert!(!gone.exists());
    }

    // The act itself, its making refused by the file system: recorded, its
    // request kept beside the file, answered unmade, said unfinished, and
    // lost as before.
    let unnamed = at.join("v".repeat(300));
    let lost = Refusal::Lost {
        path: unnamed.clone(),
    };
    let decider = decider_of(
        (
            Kept::refused(lost.clone(), None),
            a_vault(),
            table(),
            Issued::default(),
        ),
        &at.join("no-mounts"),
        at.join("no-processes"),
    );
    let mut kept = Kept::refused(lost.clone(), None);
    let (_, _, id) = kept.forfeitable().expect("forfeitable");
    let mut heard = Recording::default();
    let request = Request {
        asked: Asked::GiveUp(signed_for(id)),
        administrator: "ada".to_owned(),
    };
    let answered = decided::forfeited(&request, &decider, &mut kept, &mut heard);
    assert!(
        matches!(answered, Err(Unanswered::Unmade(_))),
        "{answered:?}"
    );
    assert!(
        at.join(format!("{}{id}", decided::KEPT_REQUEST)).exists(),
        "the request kept"
    );
    let said = heard.said();
    assert!(
        said.contains(&KEYRING_DEVICE_VAULT_GIVEN_UP.name),
        "{said:?}"
    );
    assert_eq!(
        said.last(),
        Some(&KEYRING_DEVICE_VAULT_GIVEN_UP_UNFINISHED.name),
        "{said:?}"
    );
    assert_eq!(kept.refusal(), Some(&lost));
}

/// Verifies: REQ-VAULT-350, D-20261225-0413-3 (decision 0033 as amended
/// 2026-12-28). Technique: fault-injection, the marks' directory not made
/// after the device vault is made anew, so that the pair member's
/// certificates are not marked either. Oracle: the review's finding: a
/// device vault given up and made is given up all the same, and recorded
/// -- answered so, and said as a write left unfinished, its held units left
/// to the next start; nothing says they start; the pair members' keeping
/// said unfinished too, left to the watch (decision 0128).
#[test]
fn a_device_vault_made_anew_whose_marks_are_not_made_is_given_up_all_the_same() {
    let temporary = directory("unstarted");
    let at = temporary.path();
    let vault = a_vault();
    let file = at.join(device_vault::FILE);
    let blocked = at.join("a-file");
    std::fs::write(&blocked, b"").expect("a file");
    let mut kept = lost_at(&file, &vault, Some(blocked.join("marks")));
    let (paired, table, issued) = paired_at(std::time::SystemTime::now());
    let decider = decider_of(
        (
            Kept::refused(Refusal::Lost { path: file.clone() }, None),
            paired,
            table,
            issued,
        ),
        &at.join("no-mounts"),
        at.join("no-processes"),
    );
    let (_, _, id) = kept.forfeitable().expect("forfeitable");
    let mut heard = Recording::default();
    let request = Request {
        asked: Asked::GiveUp(signed_for(id)),
        administrator: "ada".to_owned(),
    };
    let answered = decided::forfeited(&request, &decider, &mut kept, &mut heard);
    assert!(
        matches!(answered, Err(Unanswered::Unstarted(_))),
        "{answered:?}"
    );
    assert!(file.exists() && kept.place().is_some());
    let said = heard.said();
    assert_eq!(
        said[..2],
        [
            KEYRING_DEVICE_VAULT_GIVEN_UP_UNFINISHED.name,
            KEYRING_DEVICE_VAULT_GIVEN_UP.name,
        ]
    );
    assert_eq!(
        said.last(),
        Some(&KEYRING_DEVICE_VAULT_WRITE_UNFINISHED.name),
        "{said:?}"
    );
    let unfinished = heard.of(&KEYRING_DEVICE_VAULT_WRITE_UNFINISHED);
    assert!(
        unfinished.iter().any(|entry| entry.text.contains(
            "the router pair members' certificates were issued at the keyring's start and kept: "
        )),
        "{unfinished:?}"
    );
}

/// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-348. Technique: state
/// transition over the carrier's one connection: the receiver's request
/// carried to the keyring and the answer back whole -- a statement, a
/// give-up of several lines, a refusal --, and a keyring that is not there.
/// Oracle: specification: the receiver is told what the keyring said, and a
/// keyring that does not answer is said to it as a refusal and fails the
/// carrier.
#[test]
fn the_carrier_carries_the_receiver_s_request_and_the_keyring_s_answer_back() {
    let temporary = directory("carried");
    let at = temporary.path();
    let file = at.join(device_vault::FILE);
    let lost = Kept::refused(Refusal::Lost { path: file.clone() }, None);
    // What the keyring says heard for as long as the test: a journal nobody
    // hears refuses the act's record, and nothing would be given up.
    let (socket, _heard) = forfeiting_keyring(
        (at, "keyring"),
        FORFEIT_CARRIER,
        (lost, a_vault(), table(), Issued::default()),
        &at.join("no-mounts"),
    );
    let carry = |request: &str, socket: &Path| {
        let mut answer = Vec::new();
        let carried = decided::carried(request.as_bytes(), &mut answer, socket);
        (carried, String::from_utf8(answer).expect("text"))
    };
    let (carried, answer) = carry("statement ada\n", &socket);
    carried.expect("carried");
    let stated = Statement::read(&answer).expect("a statement");
    assert_eq!(
        answer,
        format!(
            "lost {}\nvault {}\nmade-by keeper.service api_token\nmade-by keeper.service \
             ssh_host_ed25519_key\n",
            file.display(),
            stated.vault
        )
    );
    let request = Request {
        asked: Asked::GiveUp(signed_for(stated.vault)),
        administrator: "ada".to_owned(),
    }
    .written();
    let (carried, answer) = carry(&format!("{request}what follows\n"), &socket);
    carried.expect("carried");
    assert_eq!(answer, "given-up\n");
    let (carried, answer) = carry("forget ada\n", &socket);
    carried.expect("carried");
    assert!(
        answer.starts_with(&format!("refused: {FORFEIT_CARRIER} asked nothing")),
        "{answer}"
    );
    let nobody = at.join("nobody");
    let (carried, answer) = carry("statement ada\n", &nobody);
    carried.expect_err("not reached");
    assert!(
        answer.starts_with(&format!(
            "refused: the keyring at {} did not answer: ",
            nobody.display()
        )),
        "{answer}"
    );
}

/// That `refusal`, the device vault at `file` lost, says so whole: the
/// file, that none is made anew, what is held, the way in, the give-up and
/// the host key's copy -- and, as its journal message, names no restore,
/// which never brings a lost device vault back ([`names_no_restore`]).
pub(super) fn says_lost(refusal: &Refusal, file: &Path) {
    let said = refusal.to_string();
    for part in [
        file.display().to_string(),
        "no new one is made in its place.".to_owned(),
        "The SSH server and what takes its keys from the device vault are held".to_owned(),
        "the machine is reached at its console".to_owned(),
        "A lost device vault never comes back from a backup.".to_owned(),
        "An administrator gives it up by `atomos machine forfeit <this machine> --at <its \
         address>` where the machine runs a receiver, which says what is lost and makes it \
         anew, empty; a machine that runs none is installed again"
            .to_owned(),
        "The SSH host key's way back is its copy in the project's vault, where one is \
         recorded; a new one is certified by the project's authority"
            .to_owned(),
    ] {
        assert!(said.contains(&part), "{said}");
    }
    names_no_restore(refusal);
}

/// That `refusal`, lost or not made, and its journal message name no
/// restore: a device vault lost never comes back from a backup, and one
/// not made never kept anything; the give-up is the way on. Neither says
/// what atomos lacks today (no "yet"), nor carries a decision's id, which
/// is no person's word (clarity-r60 N60-3, points 2 and 3).
pub(super) fn names_no_restore(refusal: &Refusal) {
    let message = refusal.message();
    let said = refusal.to_string();
    for text in [said.as_str(), message.explanation, message.remedy] {
        let words = text.to_lowercase();
        assert!(!words.contains("restore"), "{text}");
        assert!(
            !words
                .split(|c: char| !c.is_alphanumeric())
                .any(|word| word == "yet"),
            "{text}"
        );
        assert!(!text.contains("(D-20"), "{text}");
    }
    for text in [said.as_str(), message.remedy] {
        assert!(text.contains("atomos machine forfeit"), "{text}");
    }
}
