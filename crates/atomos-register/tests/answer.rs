// SPDX-License-Identifier: Apache-2.0

//! The register's answers on a machine: the one table of standing compiled
//! from the register's logged entries -- a row for each key of a subject
//! that stands, the one list of locked keys, no administrator's key a row,
//! a carried grant kept out --, written whole, and kept where a compile
//! fails.

mod common;

use std::path::Path;

use atomos_brake::class::Class;
use atomos_brake::limits::{Limit, Limits, Scope};
use atomos_cryptography::digest::{Standard, standard};
use atomos_ledger::key::Composite;
use atomos_register::act::{Act, ActId, Body, Kind, Role, Signed};
use atomos_register::answer::{self, Answered, Compiled, Uncompiled};
use atomos_register::identity::{Id, Subject};
use atomos_register::kept::{Kept, Read};
use atomos_revocation::standing::{self, Locked, Public, Row, Standing, Table};
use atomos_revocation::{Certificate, Moment, Source, Verdict};
use atomos_vault::administrator::PrivateKey;
use atomos_vault::administrator::rights::Grants;
use proptest::prelude::*;

use common::{ANNA, PROJECT, act, admission, bare, grant, key, public, signed, signer};

/// The tests' clock: when the writer logs the first act.
const NOW: u64 = 1_798_206_842_000;

/// Limits no test's acts reach: what is braked is `kept`'s tests'.
fn unbraked() -> Limits {
    let mut limits = Limits::default();
    for class in Class::ALL {
        for scope in Scope::ALL {
            limits = limits.with(
                class,
                scope,
                Limit {
                    hour: 1_000,
                    day: 1_000,
                },
            );
        }
    }
    limits
}

/// A register's writer, founded by Anna, the lone administrator, who
/// names the recovery key.
struct Writer {
    kept: Kept<Composite>,
    anna: PrivateKey,
    recovery: PrivateKey,
    /// The time the next act is logged at: a millisecond after the last.
    now: u64,
}

impl Writer {
    /// The register begun in `root`.
    fn begun(root: &Path) -> Self {
        let (anna, recovery) = (key(), key());
        let kept = Kept::open(root, signer(1), PROJECT).expect("opened");
        let mut writer = Self {
            kept,
            anna,
            recovery,
            now: NOW,
        };
        let founding = grant(writer.kept.register(), &writer.anna, ANNA, Grants::full());
        writer.anna(founding);
        let named = common::recovery(writer.kept.register(), &writer.recovery);
        writer.anna(named);
        writer
    }

    /// `signed` logged; its act's id.
    fn offer(&mut self, signed: Signed) -> ActId {
        let id = signed.act.id;
        if let Err(error) = self.kept.offer(signed, self.now, &unbraked()) {
            panic!("logged: {}", atomos_error::said(&error));
        }
        self.now += 1;
        id
    }

    /// `act` signed by Anna, logged; its id.
    fn anna(&mut self, act: Act) -> ActId {
        let anna = self.anna.clone();
        self.offer(signed(act, &[&anna]))
    }

    /// Another key of Anna's granted `full`, by her and the recovery key.
    fn administrator(&mut self) -> PrivateKey {
        let other = key();
        let granted = grant(self.kept.register(), &other, ANNA, Grants::full());
        let (anna, recovery) = (self.anna.clone(), self.recovery.clone());
        self.offer(signed(granted, &[&anna, &recovery]));
        other
    }

    /// `key` suspended by Anna; the suspension's id.
    fn suspended(&mut self, key: &PrivateKey) -> ActId {
        let id = self.kept.register().key_id(&public(key));
        self.anna(bare(Kind::Suspend, Subject::Administrator, id))
    }

    /// A subject of `kind` named `name` admitted by Anna, binding a key
    /// `[byte; 32]` for each of `keys`, its identity `identity` where one
    /// is given; its id.
    fn admitted(&mut self, kind: Subject, name: &str, keys: &[u8], identity: Option<&[u8]>) -> Id {
        let (_, mut admitted) = admission(kind, name, None, Role::Endpoint, None);
        if let Some(identity) = identity {
            identity.clone_into(&mut admitted.identity);
        }
        admitted.keys = keys.iter().map(|byte| [*byte; 32]).collect();
        let id = Id::of(PROJECT, kind, &admitted.identity);
        self.anna(act(Kind::Admit, kind, id, Body::Admission(admitted)));
        id
    }

    /// The key `digest` locked by Anna; the lock's id.
    fn key_locked(&mut self, digest: [u8; 32]) -> ActId {
        let about = Id::of(PROJECT, Subject::Key, &digest);
        self.anna(act(Kind::Lock, Subject::Key, about, Body::Digest(digest)))
    }

    /// The register as its writer holds it.
    fn read(&self) -> &Read {
        self.kept.read()
    }
}

/// `table`'s rows' digests' first bytes, in the table's order.
fn rows(table: &Table) -> Vec<u8> {
    table.rows().iter().map(|row| row.subject[0]).collect()
}

/// The digest the one list of locked keys holds an administrator's key by.
fn fingerprinted(key: &PrivateKey) -> [u8; 32] {
    standard(Standard::OpenSshFingerprint, &public(key).blob())
}

/// The compile of `read`, every entry connected.
fn compiled(read: &Read) -> Compiled {
    answer::compile(read, u64::MAX).expect("a table")
}

/// A certificate of the key `[byte; 32]`.
fn certificate(byte: u8) -> Certificate {
    Certificate {
        subject_key: [byte; 32],
        issuer_serial: [byte; 32],
        subject_and_key: [byte; 32],
    }
}

/// Verifies: REQ-REVOCATION-34. Technique: decision-table. Oracle:
/// specification (0379 item 9 and 0415 item 6 as amended on 2026-12-31:
/// a row for each key of a subject admitted and unlocked, of the kinds that
/// are rows -- the trust store's plane instances among them --; one list
/// of locked keys, each with the act that last decided it).
///
/// Each subject's standing decides its rows; each key of a subject the
/// register withdrew, each administrator's key suspended and each key
/// locked by its digest is in the one list with its act; a foreign
/// device's `WireGuard` key stands beside its row. A compile that took
/// every subject held would make rows of the locked service, the revoked
/// device and the suspended plane instance; one that left their keys out
/// of the list would let a chain their issuer signed stand.
#[test]
fn each_standing_decides_the_rows_and_the_locked_keys() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut writer = Writer::begun(directory.path());
    let second = writer.administrator();
    writer.admitted(Subject::Device, "laptop", &[1, 2], None);
    writer.admitted(Subject::Foreign, "printer", &[3], Some(&[0xab; 32]));
    let plane = writer.admitted(Subject::Plane, "plane", &[4], None);
    writer.admitted(Subject::Authority, "issuing", &[5], None);
    let service = writer.admitted(Subject::Service, "mail", &[6], None);
    let revoked = writer.admitted(Subject::Device, "stolen", &[7], None);
    writer.admitted(Subject::Plane, "standing", &[8], None);
    let suspended = writer.anna(bare(Kind::Suspend, Subject::Plane, plane));
    let locked_service = writer.anna(bare(Kind::Lock, Subject::Service, service));
    let revoke = writer.anna(bare(Kind::Revoke, Subject::Device, revoked));
    let suspension = writer.suspended(&second);
    let lock = writer.key_locked([9; 32]);
    let Compiled { table, waiting } = compiled(writer.read());
    assert_eq!(waiting, []);
    assert_eq!(rows(&table), [1, 2, 3, 5, 8]);
    let row = |byte: u8| {
        table
            .rows()
            .iter()
            .find(|row| row.subject[0] == byte)
            .copied()
    };
    assert_eq!(
        row(3),
        Some(Row {
            subject: [3; 32],
            kind: standing::Kind::Foreign,
            role: standing::Role::Endpoint,
            public: Public::WireGuard([0xab; 32]),
        })
    );
    assert_eq!(row(5).map(|row| row.kind), Some(standing::Kind::Authority));
    assert_eq!(row(8).map(|row| row.kind), Some(standing::Kind::Plane));
    assert_eq!(row(1).map(|row| row.public), Some(Public::Unnamed));
    let mut locked = vec![
        Locked {
            digest: [4; 32],
            act: suspended.0,
        },
        Locked {
            digest: [6; 32],
            act: locked_service.0,
        },
        Locked {
            digest: [7; 32],
            act: revoke.0,
        },
        Locked {
            digest: fingerprinted(&second),
            act: suspension.0,
        },
        Locked {
            digest: [9; 32],
            act: lock.0,
        },
    ];
    locked.sort_unstable_by_key(|locked| locked.digest);
    assert_eq!(table.locked(), locked);
    assert_eq!(table.moment(), Moment(writer.now - 1));
}

/// Verifies: REQ-REVOCATION-34. Technique: decision-table. Oracle:
/// specification (0379 item 9 and revocationway's table of uses: the
/// update counts only signers whose key is not locked, TLS refuses a
/// chain the table does not stand; the coldstart study's K21: a leaf
/// stands by its issuer's standing and is never a row; SSH's and
/// `WireGuard`'s readers are 47-registeranswer2's and 47-registeranswer3's).
///
/// Asked by each use this part answers, the one compiled table stands what
/// the register stands and refuses what it restricts. A table compiled
/// from the administrators' list would answer the update by name and
/// stand the suspended key.
#[test]
fn each_use_is_answered_by_the_one_table() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut writer = Writer::begun(directory.path());
    let second = writer.administrator();
    writer.admitted(Subject::Authority, "issuing", &[5], None);
    writer.admitted(Subject::Device, "laptop", &[1], None);
    let lost = writer.admitted(Subject::Device, "lost", &[2], None);
    writer.anna(bare(Kind::Lock, Subject::Device, lost));
    writer.suspended(&second);
    let held = Standing::new(compiled(writer.read()).table);
    let stands = Verdict::NotRevoked {
        source: Source::Register,
        as_of: held.moment(),
    };
    let refused = Verdict::Revoked {
        source: Source::Register,
        as_of: held.moment(),
    };
    // TLS: the admitted device under the authority; the locked one; a
    // leaf that is no row under the authority; the device under an issuer
    // the register never admitted.
    for (chain, verdict) in [
        ([1, 5], stands),
        ([2, 5], refused),
        ([8, 5], stands),
        ([1, 6], refused),
    ] {
        assert_eq!(
            held.judge(&chain.map(certificate)),
            verdict,
            "{chain:?} for TLS"
        );
    }
    assert_eq!(held.row(&[8; 32]), None, "a leaf is never a row");
    // The update: Anna's key signs, her second key, suspended, does not.
    assert_eq!(held.locked(&fingerprinted(&writer.anna)), None);
    assert!(held.locked(&fingerprinted(&second)).is_some());
}

/// Verifies: REQ-REVOCATION-34. Technique: state-transition. Oracle:
/// specification (0379 item 6; the coordinator's ruling of 2026-12-28
/// 13:05, D-20261228-0255, as acts-r10 bounded it: on a machine of a
/// project with a plane, a handed grant is kept as received and goes into
/// no table, a handed restriction goes into the next table at once; the
/// coordinator's answer 5 of 2026-12-28 03:15: the moment the last
/// connected state's).
///
/// Entries past those that came connected restrict at once and grant
/// nothing: the handed admission waits, the handed revoke acts, and the
/// moment stays the connected entries'. A compile that took every entry
/// as connected would let the new device in.
#[test]
fn a_handed_admission_waits_and_a_handed_revoke_acts_at_once() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut writer = Writer::begun(directory.path());
    writer.admitted(Subject::Device, "laptop", &[1], None);
    let gone = writer.admitted(Subject::Device, "gone", &[2], None);
    let connected = writer.read().checkpoint.size;
    let moment = writer.now - 1;
    // Handed in at a site the register cannot be asked from.
    writer.admitted(Subject::Device, "new", &[3], None);
    let admission = writer
        .read()
        .entries
        .last()
        .map(|entry| entry.act.act.id)
        .expect("the admission");
    writer.anna(bare(Kind::Revoke, Subject::Device, gone));
    let Compiled { table, waiting } = answer::compile(writer.read(), connected).expect("a table");
    assert_eq!(rows(&table), [1]);
    assert_eq!(
        table
            .locked()
            .iter()
            .map(|locked| locked.digest[0])
            .collect::<Vec<_>>(),
        [2],
        "the handed revoke's key locked"
    );
    assert_eq!(waiting, [admission]);
    assert_eq!(table.moment(), Moment(moment));
    // Once connected, the grant is in.
    let whole = compiled(writer.read());
    assert_eq!(rows(&whole.table), [1, 3]);
    assert_eq!(whole.waiting, []);
    assert_eq!(whole.table.moment(), Moment(writer.now - 1));
}

/// Verifies: REQ-REVOCATION-34. Technique: boundary. Oracle: specification
/// (0379 item 9: never shortened to nothing; the coordinator's answer 5 of
/// 2026-12-28 03:15: the table's moment the last register state's, never
/// the compile's).
///
/// A register that stands no key and locks none compiles to nothing; the
/// first key locked makes a table whose moment is that entry's, however
/// often it is compiled; a lock that came carried alone acts with no
/// moment of a connected state.
#[test]
fn nothing_is_never_compiled_and_the_moment_is_the_last_entry_s() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut writer = Writer::begun(directory.path());
    assert_eq!(
        answer::compile(writer.read(), u64::MAX),
        Err(Uncompiled::Nothing)
    );
    writer.key_locked([4; 32]);
    let first = compiled(writer.read());
    assert_eq!(first.table.moment(), Moment(NOW + 2));
    assert_eq!(compiled(writer.read()), first);
    let carried = answer::compile(writer.read(), 0).expect("a table");
    assert_eq!(carried.table.moment(), Moment(0));
    assert_eq!(carried.table.locked(), first.table.locked());
}

/// Verifies: REQ-REVOCATION-35. Technique: fault-injection. Oracle:
/// specification (0379 items 8 and 9 as amended: the last good table kept
/// where a new one is not installed, said with its age and its reason; a
/// table of no byte never installed; a table never lifted by an earlier
/// one).
///
/// A table that does not read, one of an earlier moment and a write that
/// cannot be made each leave the last good table as it was, said with its
/// age; a broken table answers nothing and is replaced whole by the next
/// install. A writer that truncated the old table before it wrote would
/// leave fewer bytes than the good table's; one that took any table handed
/// would lift the later table's lock.
#[test]
fn a_table_not_installed_keeps_the_last_good_one_and_says_its_age() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut writer = Writer::begun(directory.path());
    writer.admitted(Subject::Device, "laptop", &[1], None);
    let earlier = compiled(writer.read()).table;
    writer.key_locked([9; 32]);
    let later = compiled(writer.read()).table;
    let state = tempfile::tempdir().expect("a state directory");
    let path = state.path().join("project");
    assert!(matches!(answer::held(&path), Ok(None)));
    let now = Some(NOW + 60_000);
    assert_eq!(
        answer::answered(Ok(later.clone()), &path, now),
        Answered::Installed(later.clone())
    );
    let good = std::fs::read(&path).expect("the table");
    assert_eq!(good, later.write());
    assert!(matches!(answer::held(&path), Ok(Some(table)) if table == later));
    let last_good = Some(answer::Kept {
        table: later.clone(),
        age: Some(NOW + 60_000 - later.moment().0),
    });
    // A table that does not read.
    assert_eq!(
        answer::answered(Err("the image's table is cut short".to_owned()), &path, now),
        Answered::Kept {
            reason: "the image's table is cut short".to_owned(),
            kept: last_good.clone(),
        }
    );
    assert_eq!(std::fs::read(&path).expect("the table"), good);
    // A table of an earlier moment: an image fallen back to.
    let Answered::Kept { reason, kept } = answer::answered(Ok(earlier), &path, now) else {
        panic!("kept");
    };
    assert!(
        reason.contains("earlier than the one installed"),
        "{reason}"
    );
    assert_eq!(kept, last_good);
    assert_eq!(std::fs::read(&path).expect("the table"), good);
    // No clock read: the table's age is not known, never taken for none.
    let Answered::Kept { kept, .. } = answer::answered(Err("unread".to_owned()), &path, None)
    else {
        panic!("kept");
    };
    assert_eq!(kept.map(|kept| kept.age), Some(None));
    // A write that cannot be made: the table's directory is not there.
    let away = state.path().join("away").join("project");
    let Answered::Kept { reason, kept } = answer::answered(Ok(later.clone()), &away, now) else {
        panic!("kept");
    };
    assert!(
        reason.starts_with("the table cannot be written to "),
        "{reason}"
    );
    assert_eq!(kept, None);
    // A broken table answers nothing, and the next install replaces it.
    std::fs::write(&path, &good[..good.len() - 1]).expect("broken");
    assert!(answer::held(&path).is_err());
    assert!(matches!(
        answer::answered(Err("unread".to_owned()), &path, now),
        Answered::Kept { kept: None, .. }
    ));
    assert_eq!(
        answer::answered(Ok(later.clone()), &path, now),
        Answered::Installed(later)
    );
    assert_eq!(std::fs::read(&path).expect("the table"), good);
    // A file longer than any table is read no further than the bound.
    std::fs::write(&path, vec![b'a'; standing::LONGEST + 2]).expect("long");
    assert!(answer::held(&path).is_err());
}

/// Verifies: REQ-REVOCATION-34. Technique: fault-injection. Oracle:
/// specification (the coordinator's ruling 1 on the block's review,
/// 2026-12-31: compiled per entry, an entry that is refused grants nothing
/// and locks its subject's keys, and is named; simpler-r53's finding 7: the
/// receiver's pinned key a row of each machine whose receiver stands, a
/// class's device none).
///
/// A log with an entry the register's rule refuses and one that does not
/// read is refused whole by a reading of the whole register, and read
/// entry by entry by the compile: both returned by their places, the
/// refused lock's device's keys -- its receiver's too -- locked under the
/// refused act, the table's moment the refused entry's. A receiver's key
/// is a row beside its standing device's, locked beside a revoked one's,
/// and none of a class's device. A compile that read the log whole would
/// make no table at all; one that passed over a refused lock as nothing
/// would leave the device standing.
#[test]
fn a_refused_entry_grants_nothing_and_locks_its_subject_s_keys() {
    use atomos_ledger::key::Verifier;
    use atomos_register::entry::Entry;
    let directory = tempfile::tempdir().expect("a directory");
    let mut writer = Writer::begun(directory.path());
    writer.admitted(Subject::Device, "laptop", &[1], None);
    let disputed = writer.admitted(Subject::Device, "disputed", &[2], None);
    let gone = writer.admitted(Subject::Device, "gone", &[3], None);
    let revoke = writer.anna(bare(Kind::Revoke, Subject::Device, gone));
    let (_, mut kiosk) = admission(Subject::Device, "kiosk", None, Role::Endpoint, None);
    kiosk.class = Some("kiosk".to_owned());
    kiosk.keys = vec![[4; 32]];
    let kiosk_id = Id::of(PROJECT, Subject::Device, &kiosk.identity);
    writer.anna(act(
        Kind::Admit,
        Subject::Device,
        kiosk_id,
        Body::Admission(kiosk),
    ));
    let taken = writer.read().entries.len();
    drop(writer);
    // A lock no administrator signed, and an entry that does not read.
    let stranger = key();
    let lock = signed(bare(Kind::Lock, Subject::Device, disputed), &[&stranger]);
    let refused_act = lock.act.id;
    let logged = NOW + 1_000;
    appended(
        directory.path(),
        &[
            Entry {
                logged,
                alarms: Vec::new(),
                act: lock,
            }
            .text()
            .into_bytes(),
            b"atomos-register-entry\nlogged now\n".to_vec(),
        ],
    );
    let trusted = [Verifier::of(&signer(1)).expect("a verifier")];
    assert!(atomos_register::kept::read(directory.path(), PROJECT, &trusted).is_err());
    let (read, refused) =
        atomos_register::kept::read_each(directory.path(), PROJECT, &trusted).expect("read");
    assert_eq!(read.entries.len(), taken);
    let places: Vec<(u64, bool)> = refused
        .iter()
        .map(|refused| (refused.index, refused.entry.is_some()))
        .collect();
    let taken = u64::try_from(taken).expect("a count");
    assert_eq!(places, [(taken, true), (taken + 1, false)]);
    let receivers = [
        ("laptop".to_owned(), [0x51; 32]),
        ("disputed".to_owned(), [0x52; 32]),
        ("gone".to_owned(), [0x53; 32]),
        ("kiosk".to_owned(), [0x54; 32]),
    ];
    let Compiled { table, .. } = answer::compile_beside(
        &read,
        answer::Beside {
            refused: &refused,
            receivers: &receivers,
        },
        u64::MAX,
    )
    .expect("a table");
    assert_eq!(table.moment(), Moment(logged));
    assert_eq!(rows(&table), [1, 2, 4, 0x51, 0x52]);
    let locked: Vec<(u8, [u8; 32])> = table
        .locked()
        .iter()
        .map(|locked| (locked.digest[0], locked.act))
        .collect();
    assert_eq!(
        locked,
        [
            (2, refused_act.0),
            (3, revoke.0),
            (0x52, refused_act.0),
            (0x53, revoke.0)
        ]
    );
    let held = Standing::new(table);
    assert!(matches!(
        held.judge(&[certificate(2)]),
        Verdict::Revoked { .. }
    ));
}

/// `entries`, each as its bytes, appended to the register's log in `root`
/// as its writer's checkpoint key signs it, past its writer's rule.
fn appended(root: &Path, entries: &[Vec<u8>]) {
    use atomos_ledger::log::Log;
    use atomos_ledger::store::Directory;
    let mut log = Log::open(
        Directory::open(root).expect("a store"),
        signer(1),
        &atomos_register::checkpoint::origin(PROJECT),
    )
    .expect("the log");
    for bytes in entries {
        log.append(&[bytes.as_slice()], None).expect("appended");
    }
}

/// Verifies: REQ-REVOCATION-34. Technique: decision-table. Oracle:
/// specification (the coordinator's ruling 3 on the block's review,
/// 2026-12-31: per entry, a refused entry grants nothing and locks the keys
/// of its subject; 0415 item 6: a row stands with the role its subject was
/// admitted with, a receiver's with its device's).
///
/// Each kind of refused entry locks the keys it names under its own act:
/// an admission's of a subject the register never held, a digest's, the
/// keys the register binds to a service it holds, and an administrator's
/// key by its fingerprint's digest. A device the register holds without a
/// name has no receiver's row; an infrastructure device's row and its
/// receiver's stand as infrastructure. A compile that locked a refused
/// device's keys alone would leave the others standing.
#[test]
fn every_key_a_refused_entry_names_is_locked_under_its_own_act() {
    use atomos_ledger::key::Verifier;
    use atomos_register::entry::Entry;
    let directory = tempfile::tempdir().expect("a directory");
    let mut writer = Writer::begun(directory.path());
    let second = writer.administrator();
    let service = writer.admitted(Subject::Service, "mail", &[6], None);
    for (name, role, byte) in [
        (Some("router"), Role::Infrastructure, 0x0c),
        (None, Role::Endpoint, 0x0b),
    ] {
        let (id, body) = device_admitted(name, role, byte);
        writer.anna(act(Kind::Admit, Subject::Device, id, body));
    }
    let second_id = writer.kept.register().key_id(&public(&second));
    drop(writer);
    // Four acts no administrator signed, each logged past the rule.
    let stranger = key();
    let (newcomer, body) = device_admitted(Some("newcomer"), Role::Endpoint, 0x60);
    let digest = [0x61; 32];
    let about = Id::of(PROJECT, Subject::Key, &digest);
    let unruled = [
        act(Kind::Admit, Subject::Device, newcomer, body),
        act(Kind::Lock, Subject::Key, about, Body::Digest(digest)),
        bare(Kind::Lock, Subject::Service, service),
        bare(Kind::Suspend, Subject::Administrator, second_id),
    ]
    .map(|act| signed(act, &[&stranger]));
    let acts = unruled.each_ref().map(|signed| signed.act.id.0);
    let entries = unruled.map(|act| {
        Entry {
            logged: NOW + 1_000,
            alarms: Vec::new(),
            act,
        }
        .text()
        .into_bytes()
    });
    appended(directory.path(), &entries);
    let trusted = [Verifier::of(&signer(1)).expect("a verifier")];
    let (read, refused) =
        atomos_register::kept::read_each(directory.path(), PROJECT, &trusted).expect("read");
    assert_eq!(refused.len(), 4);
    assert!(refused.iter().all(|refused| refused.entry.is_some()));
    let receivers = [("router".to_owned(), [0x5c; 32])];
    let Compiled { table, .. } = answer::compile_beside(
        &read,
        answer::Beside {
            refused: &refused,
            receivers: &receivers,
        },
        u64::MAX,
    )
    .expect("a table");
    assert_eq!(rows(&table), [6, 0x0b, 0x0c, 0x5c]);
    let roles: Vec<(u8, standing::Role)> = table
        .rows()
        .iter()
        .map(|row| (row.subject[0], row.role))
        .collect();
    let (endpoint, infrastructure) = (standing::Role::Endpoint, standing::Role::Infrastructure);
    assert_eq!(
        roles,
        [
            (6, endpoint),
            (0x0b, endpoint),
            (0x0c, infrastructure),
            (0x5c, infrastructure)
        ]
    );
    let mut locked: Vec<Locked> = [[0x60; 32], digest, [6; 32], fingerprinted(&second)]
        .into_iter()
        .zip(acts)
        .map(|(digest, act)| Locked { digest, act })
        .collect();
    locked.sort_unstable_by_key(|locked| locked.digest);
    assert_eq!(table.locked(), locked);
    let held = Standing::new(table);
    assert!(matches!(
        held.judge(&[certificate(6)]),
        Verdict::Revoked { .. }
    ));
}

/// A device's admission, named `name` where it has one, of `role`, binding
/// the key `[byte; 32]`: its id and its body.
fn device_admitted(name: Option<&str>, role: Role, byte: u8) -> (Id, Body) {
    let (id, mut admitted) = admission(
        Subject::Device,
        name.unwrap_or("a device without a name"),
        None,
        role,
        None,
    );
    admitted.name = name.map(str::to_owned);
    admitted.keys = vec![[byte; 32]];
    (id, Body::Admission(admitted))
}

/// Verifies: REQ-REVOCATION-34. Technique: state-transition. Oracle:
/// specification (0379 item 9 and 0415 item 6: every administrator's key
/// removed is in the one list of locked keys with the act that last
/// decided it -- a renewal removes the key it replaces).
///
/// A key renewed is locked under its renewal, and the key that renews it
/// is neither a row nor locked. A compile that named the act the old key
/// was granted by would lock it under an act that decided nothing of its
/// removal.
#[test]
fn a_key_renewed_is_locked_under_its_renewal() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut writer = Writer::begun(directory.path());
    let old = writer.administrator();
    let new = key();
    let renewal = common::renewal(writer.kept.register(), (&old, &new), ANNA, Grants::full());
    let renewed = writer.offer(signed(renewal, &[&old]));
    let Compiled { table, .. } = compiled(writer.read());
    assert_eq!(
        table.locked(),
        [Locked {
            digest: fingerprinted(&old),
            act: renewed.0,
        }]
    );
    assert_eq!(table.rows(), []);
}

/// Verifies: REQ-REVOCATION-34. Technique: state-transition. Oracle:
/// specification (L2 and L4(b) of acts-r10 r29: a person's key locked by
/// its digest, in the one list of locked keys, which grants nothing).
///
/// A key locked by its digest is in the next table's list, and every
/// chain of that key is refused, its issuer standing or not; its unlock,
/// one holder's (decision 0418), takes it out of the table after. A table
/// that held the lock as a row would stand the key it locks.
#[test]
fn a_key_locked_by_its_digest_is_refused_by_the_next_table() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut writer = Writer::begun(directory.path());
    writer.admitted(Subject::Authority, "issuing", &[5], None);
    let person = [0x70; 32];
    let chain = [certificate(0x70), certificate(5)];
    let before = Standing::new(compiled(writer.read()).table);
    assert!(matches!(before.judge(&chain), Verdict::NotRevoked { .. }));
    let lock = writer.key_locked(person);
    let after = Standing::new(compiled(writer.read()).table);
    assert!(matches!(after.judge(&chain), Verdict::Revoked { .. }));
    assert!(matches!(after.judge(&chain[..1]), Verdict::Revoked { .. }));
    assert_eq!(
        after.locked(&person),
        Some(&Locked {
            digest: person,
            act: lock.0,
        })
    );
    assert_eq!(after.row(&person), None);
    let about = Id::of(PROJECT, Subject::Key, &person);
    let unlock = act(Kind::Unlock, Subject::Key, about, Body::Digest(person));
    writer.anna(unlock);
    let unlocked = Standing::new(compiled(writer.read()).table);
    assert_eq!(unlocked.locked(&person), None);
    assert!(matches!(unlocked.judge(&chain), Verdict::NotRevoked { .. }));
}

/// An act a generated project makes.
#[derive(Debug, Clone)]
enum Made {
    /// Another administrator's key granted, and suspended where
    /// `suspended`.
    Administrator { suspended: bool },
    /// A subject of the row kind numbered `kind` admitted, binding a key
    /// for each of `keys` no subject binds yet.
    Admitted { kind: usize, keys: Vec<u8> },
    /// The key `[digest; 32]` locked, where it is not yet.
    Locked { digest: u8 },
}

/// A generated act.
fn act_made() -> impl Strategy<Value = Made> {
    prop_oneof![
        any::<bool>().prop_map(|suspended| Made::Administrator { suspended }),
        (0..6_usize, proptest::collection::vec(1_u8..=200, 0..3))
            .prop_map(|(kind, keys)| Made::Admitted { kind, keys }),
        (201_u8..=255).prop_map(|digest| Made::Locked { digest }),
    ]
}

/// The subjects that are rows, by number.
const KINDS: [Subject; 6] = [
    Subject::Device,
    Subject::Guest,
    Subject::Foreign,
    Subject::Plane,
    Subject::Authority,
    Subject::Service,
];

proptest! {
    // Each case writes a register's log to disk and makes keys: the tier's
    // count of cases would take minutes.
    #![proptest_config(atomos_testkit::properties::with_cases(32))]

    /// Verifies: REQ-REVOCATION-34. Technique: property. Oracle:
    /// specification (D-20261230-0023: no image and no machine carries the
    /// administrators' list or their keys; a project without a plane
    /// carries its table in its image).
    ///
    /// Over generated projects, no administrator's key is ever a row, every
    /// row is a key an admitted subject binds, and every administrator's
    /// key suspended is locked. A compile that made rows of the
    /// administrators' list would make one of each key granted.
    #[test]
    fn no_administrator_s_key_is_ever_a_row(acts in proptest::collection::vec(act_made(), 1..10)) {
        let directory = tempfile::tempdir().expect("a directory");
        let mut writer = Writer::begun(directory.path());
        let mut administrators = vec![writer.anna.clone()];
        let mut suspended = Vec::new();
        let mut bound: Vec<u8> = Vec::new();
        let mut locked: Vec<u8> = Vec::new();
        for (number, made) in acts.iter().enumerate() {
            match made {
                Made::Administrator { suspended: is } => {
                    let other = writer.administrator();
                    if *is {
                        writer.suspended(&other);
                        suspended.push(fingerprinted(&other));
                    }
                    administrators.push(other);
                }
                Made::Admitted { kind, keys } => {
                    let mut fresh: Vec<u8> = Vec::new();
                    for byte in keys {
                        if !bound.contains(byte) && !fresh.contains(byte) {
                            fresh.push(*byte);
                        }
                    }
                    bound.extend(fresh.iter().copied());
                    let name = format!("subject-{number}");
                    let identity = [u8::try_from(number).expect("under ten"); 32];
                    writer.admitted(KINDS[*kind], &name, &fresh, Some(&identity));
                }
                Made::Locked { digest } => {
                    if !locked.contains(digest) {
                        locked.push(*digest);
                        writer.key_locked([*digest; 32]);
                    }
                }
            }
        }
        let Ok(Compiled { table, .. }) = answer::compile(writer.read(), u64::MAX) else {
            prop_assert!(bound.is_empty() && suspended.is_empty() && locked.is_empty());
            return Ok(());
        };
        for administrator in &administrators {
            let digest = fingerprinted(administrator);
            prop_assert!(table.rows().iter().all(|row| row.subject != digest));
        }
        prop_assert!(table.rows().iter().all(|row| bound.contains(&row.subject[0])));
        prop_assert_eq!(table.rows().len(), bound.len());
        for digest in &suspended {
            prop_assert!(table.locked().iter().any(|locked| locked.digest == *digest));
        }
        prop_assert_eq!(table.locked().len(), suspended.len() + locked.len());
    }
}
