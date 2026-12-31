// SPDX-License-Identifier: Apache-2.0

//! The register kept as a log of the one log engine: what is offered is
//! judged and braked before it is appended, what is appended reads back,
//! and a log one of whose entries the register's rule refuses is no
//! register.

mod common;

use atomos_brake::class::Class;
use atomos_brake::limits::{Limit, Limits, Scope};
use atomos_ledger::key::{Composite, Verifier};
use atomos_ledger::log::Log;
use atomos_ledger::store::Directory;
use atomos_register::act::{Body, Kind, Role};
use atomos_register::brake;
use atomos_register::checkpoint::{self, origin};
use atomos_register::entry::Entry;
use atomos_register::identity::Subject;
use atomos_register::kept::{self, Error, Kept};
use atomos_register::standing::Standing;
use atomos_vault::administrator::PrivateKey;

use common::{
    ANNA, BEN, PROJECT, act, admission, bare, expires, grant, key, public, seeded, signed, signer,
};

/// Its verifier.
fn verifier(seed: u8) -> Verifier {
    Verifier::of(&signer(seed)).expect("a verifier")
}

/// The tests' clock.
const NOW: u64 = 1_798_206_842_000;

/// A register begun in `root` by Anna, the lone administrator, naming the
/// recovery key `recovery`, with one endpoint and one infrastructure
/// machine admitted.
fn begun(root: &std::path::Path, anna: &PrivateKey, recovery: &PrivateKey) -> Kept<Composite> {
    let mut kept = Kept::open(root, signer(1), PROJECT).expect("opened");
    let founding = grant(
        kept.register(),
        anna,
        ANNA,
        atomos_vault::administrator::rights::Grants::full(),
    );
    kept.offer(signed(founding, &[anna]), NOW, &Limits::default())
        .expect("the founding grant");
    let named = common::recovery(kept.register(), recovery);
    kept.offer(signed(named, &[anna]), NOW, &Limits::default())
        .expect("the recovery key named");
    for (name, role) in [("laptop-1", Role::Endpoint), ("gw", Role::Infrastructure)] {
        let (id, admitted) = admission(Subject::Device, name, Some("berlin"), role, None);
        kept.offer(
            signed(
                act(Kind::Admit, Subject::Device, id, Body::Admission(admitted)),
                &[anna],
            ),
            NOW,
            &Limits::default(),
        )
        .expect("an admission");
    }
    kept
}

#[test]
fn what_the_writer_logs_reads_back_whole_beside_it_and_after_it_is_reopened() {
    let directory = tempfile::tempdir().expect("a directory");
    let (anna, recovery) = (key(), key());
    let mut kept = begun(directory.path(), &anna, &recovery);
    let laptop = kept
        .register()
        .named("laptop-1", &[Subject::Device])
        .map(|(id, _)| *id)
        .expect("laptop-1");
    let logged = kept
        .offer(
            signed(bare(Kind::Lock, Subject::Device, laptop), &[&anna]),
            NOW + 1,
            &Limits::default(),
        )
        .expect("a lock");
    assert_eq!(logged.index, 4);
    assert_eq!(logged.alarms, []);
    assert_eq!(kept.read().checkpoint.size, 5);
    let read =
        kept::read(directory.path(), PROJECT, &[verifier(1)]).expect("read beside its writer");
    assert_eq!(&read.register, kept.register());
    assert_eq!(read.made, kept.read().made);
    assert_eq!(
        read.entries.iter().map(Entry::text).collect::<Vec<_>>(),
        kept.read()
            .entries
            .iter()
            .map(Entry::text)
            .collect::<Vec<_>>()
    );
    assert_eq!(read.entries[4].logged, NOW + 1);
    drop(kept);
    let reopened = Kept::open(directory.path(), signer(1), PROJECT).expect("reopened");
    assert_eq!(
        reopened
            .register()
            .subject(&laptop)
            .map(|held| held.standing),
        Some(Standing::Locked)
    );
    // The head is the register's checkpoint, held to its writer's key.
    let note = std::fs::read_to_string(directory.path().join("checkpoint")).expect("the head");
    let head = checkpoint::verified(&note, PROJECT, &[verifier(1)]).expect("verified");
    assert_eq!(head.size, 5);
    assert!(matches!(
        checkpoint::verified(&note, "home", &[verifier(1)]),
        Err(checkpoint::Error::Origin { origin }) if origin == "atomos-register/office"
    ));
    assert!(matches!(
        checkpoint::verified(&note, PROJECT, &[verifier(2)]),
        Err(checkpoint::Error::Checkpoint(_))
    ));
    assert!(matches!(
        kept::read(directory.path(), PROJECT, &[verifier(2)]),
        Err(Error::Log(_))
    ));
}

#[test]
fn a_refused_or_braked_act_is_never_appended() {
    let directory = tempfile::tempdir().expect("a directory");
    let (anna, recovery) = (key(), key());
    let mut kept = begun(directory.path(), &anna, &recovery);
    let laptop = kept
        .register()
        .named("laptop-1", &[Subject::Device])
        .map(|(id, _)| *id)
        .expect("laptop-1");
    let stranger = key();
    let refused = kept
        .offer(
            signed(bare(Kind::Lock, Subject::Device, laptop), &[&stranger]),
            NOW,
            &Limits::default(),
        )
        .expect_err("a stranger's lock");
    assert_eq!(
        atomos_error::said(&refused),
        format!(
            "the register refuses the act: {} is no administrator's key on the register, nor the \
             recovery key, nor the subject's owner's",
            public(&stranger).fingerprint()
        )
    );
    // Ben, granted by the recovery key, holds `lock` alone; a limit of no
    // lock at all refuses his.
    let ben = key();
    let granted = grant(
        kept.register(),
        &ben,
        BEN,
        common::on_project(atomos_vault::administrator::rights::Right::Lock),
    );
    kept.offer(signed(granted, &[&recovery]), NOW, &Limits::default())
        .expect("Ben granted");
    let none = Limits::default().with(Class::DeviceLocks, Scope::Actor, Limit { hour: 0, day: 0 });
    let braked = kept
        .offer(
            signed(bare(Kind::Lock, Subject::Device, laptop), &[&ben]),
            NOW,
            &none,
        )
        .expect_err("past a limit, alone, without full");
    assert!(matches!(braked, Error::Braked(_)));
    assert_eq!(kept.read().checkpoint.size, 5);
    let read = kept::read(directory.path(), PROJECT, &[verifier(1)]).expect("read");
    assert_eq!(read.checkpoint.size, 5);
    assert_eq!(
        read.register.subject(&laptop).map(|held| held.standing),
        Some(Standing::Admitted)
    );
}

#[test]
fn an_act_that_would_not_read_back_is_refused_before_it_is_judged() {
    let directory = tempfile::tempdir().expect("a directory");
    let (anna, recovery) = (key(), key());
    let mut kept = begun(directory.path(), &anna, &recovery);
    let (id, admitted) = admission(Subject::Device, "laptop-2", None, Role::Endpoint, None);
    // One key more than the act's reader takes: signed, and refused before
    // the register's rule judges it.
    let mut keyed = admitted.clone();
    keyed.keys = (0..=atomos_register::act::KEYS)
        .map(|at| [u8::try_from(at).expect("a byte"); 32])
        .collect();
    let refused = kept
        .offer(
            signed(
                act(Kind::Admit, Subject::Device, id, Body::Admission(keyed)),
                &[&anna],
            ),
            NOW,
            &Limits::default(),
        )
        .expect_err("seventeen keys");
    assert!(
        atomos_error::said(&refused).starts_with(
            "the act would not read back, and is not logged: line 25 of the act is not a key \
             bound to it"
        ),
        "{}",
        atomos_error::said(&refused)
    );
    // Signed over once more than the form carries: refused before the
    // register's rule judges it, and nothing logged.
    let anna_nine = [&anna; atomos_statement::SIGNATURES + 1];
    let refused = kept
        .offer(
            signed(
                act(Kind::Admit, Subject::Device, id, Body::Admission(admitted)),
                &anna_nine,
            ),
            NOW,
            &Limits::default(),
        )
        .expect_err("nine signatures");
    assert!(
        atomos_error::said(&refused).starts_with(
            "the act would not read back, and is not logged: the act is no signed statement of \
             the one form: the statement carries 9 signatures, and a statement carries at most 8"
        ),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(kept.read().checkpoint.size, 4);
    let read =
        kept::read(directory.path(), PROJECT, &[verifier(1)]).expect("the register reads still");
    assert_eq!(read.checkpoint.size, 4);
    assert_eq!(read.register.subject(&id), None);
}

/// A grant of ben's key on the four scoped rights over `names` machines of
/// 63 bytes, dealt in turn, and `last` beside them under the last right:
/// as wide an act as the form takes.
fn wide(
    id: atomos_register::identity::Id,
    ben: &PrivateKey,
    names: usize,
    last: Option<&str>,
) -> atomos_register::act::Act {
    use atomos_vault::administrator::rights::{self, Grant, Grants, Right};
    let scoped = [
        Right::Rollout,
        Right::Enrol,
        Right::Diagnostics,
        Right::Lock,
    ];
    let grants = scoped
        .iter()
        .enumerate()
        .map(|(at, right)| {
            let mut machines: std::collections::BTreeSet<String> = (0..names)
                .filter(|name| name % scoped.len() == at)
                .map(|name| format!("m{name:0>62}"))
                .collect();
            if at + 1 == scoped.len() {
                machines.extend(last.map(str::to_owned));
            }
            Grant {
                right: *right,
                scope: rights::Scope::Machines(machines),
            }
        })
        .collect();
    act(
        Kind::Grant,
        Subject::Administrator,
        id,
        Body::Grant {
            person: BEN,
            key: public(ben),
            seeded: seeded(),
            expires: expires(),
            rights: Grants::new(grants).expect("grants").into(),
        },
    )
}

#[test]
fn an_act_that_reads_back_but_whose_entry_the_log_cannot_hold_is_refused_as_such() {
    let directory = tempfile::tempdir().expect("a directory");
    let (anna, recovery, ben) = (key(), key(), key());
    let mut kept = begun(directory.path(), &anna, &recovery);
    let id = kept.register().key_id(&public(&ben));
    let largest = atomos_register::entry::LARGEST;
    // Ben's key, the second administrator's: the recovery key's to grant.
    let length = |names: usize, last: Option<&str>| {
        signed(wide(id, &ben, names, last), &[&recovery])
            .text()
            .len()
    };
    // As many names as the form's length takes, then one shorter name
    // filling the act to the form's last byte: an act that reads back,
    // whose entry's own lines put it past the log's entry.
    let mut names = 4;
    while length(names + 1, None) <= largest {
        names += 1;
    }
    let left = largest - length(names, None);
    let last = (left > 1).then(|| format!("z{}", "0".repeat(left - 2)));
    let widest = signed(wide(id, &ben, names, last.as_deref()), &[&recovery]);
    assert!((largest - 1..=largest).contains(&widest.text().len()));
    atomos_register::act::read(widest.text().as_bytes()).expect("the act reads back");
    let refused = kept
        .offer(widest, NOW, &Limits::default())
        .expect_err("an entry past the log's");
    let said = atomos_error::said(&refused);
    assert!(
        matches!(
            &refused,
            Error::Unloggable {
                why: atomos_register::entry::Error::Large { size },
            } if *size > largest
        ),
        "{said}"
    );
    assert!(
        said.starts_with(
            "the act's entry would be longer than the register's log holds, and is not logged: \
             the entry is "
        ),
        "{said}"
    );
    assert!(
        said.ends_with(&format!(" bytes, and an entry is at most {largest}")),
        "{said}"
    );
    assert_eq!(kept.read().checkpoint.size, 4);
    // Eight names fewer, its entry within the log's: logged.
    kept.offer(
        signed(wide(id, &ben, names - 8, last.as_deref()), &[&recovery]),
        NOW,
        &Limits::default(),
    )
    .expect("logged");
    assert_eq!(kept.read().checkpoint.size, 5);
}

#[test]
fn four_eyes_of_two_people_one_of_whom_granted_the_other_today_are_braked_at_the_writer() {
    let directory = tempfile::tempdir().expect("a directory");
    let (anna, recovery, ben, carla) = (key(), key(), key(), key());
    let mut kept = begun(directory.path(), &anna, &recovery);
    let full = atomos_vault::administrator::rights::Grants::full;
    let granted = grant(kept.register(), &ben, BEN, full());
    kept.offer(signed(granted, &[&recovery]), NOW, &Limits::default())
        .expect("Ben, by the recovery key");
    let granted = grant(kept.register(), &carla, common::CARLA, full());
    kept.offer(signed(granted, &[&anna, &ben]), NOW, &Limits::default())
        .expect("Carla, by Anna and Ben");
    let laptop = kept
        .register()
        .named("laptop-1", &[Subject::Device])
        .map(|(id, _)| *id)
        .expect("laptop-1");
    kept.offer(
        signed(bare(Kind::Lock, Subject::Device, laptop), &[&anna]),
        NOW,
        &Limits::default(),
    )
    .expect("a lock");
    // Carla with Ben, who granted her an hour ago: whichever signs first.
    for keys in [[&carla, &ben], [&ben, &carla]] {
        let braked = kept
            .offer(
                signed(bare(Kind::Unlock, Subject::Device, laptop), &keys),
                NOW + 3_600_000,
                &Limits::default(),
            )
            .expect_err("Ben and Carla, whom he granted");
        assert!(
            matches!(braked, Error::Braked(brake::Braked::Granted { person }) if person == common::CARLA),
            "{braked:?}"
        );
    }
    // A day on, they are two pairs of eyes.
    kept.offer(
        signed(bare(Kind::Unlock, Subject::Device, laptop), &[&carla, &ben]),
        NOW + 86_400_000,
        &Limits::default(),
    )
    .expect("a day later");
}

#[test]
fn a_lock_then_a_revoke_of_one_subject_counts_once_and_a_second_infrastructure_lock_alarms() {
    let directory = tempfile::tempdir().expect("a directory");
    let (anna, recovery) = (key(), key());
    let mut kept = begun(directory.path(), &anna, &recovery);
    let id = |name: &str| {
        kept.register()
            .named(name, &[Subject::Device])
            .map(|(id, _)| *id)
            .expect("admitted")
    };
    let (laptop, router) = (id("laptop-1"), id("gw"));
    let (_, second) = admission(
        Subject::Device,
        "gw-2",
        Some("hamburg"),
        Role::Infrastructure,
        None,
    );
    let second_id = atomos_register::identity::Id::of(PROJECT, Subject::Device, &second.identity);
    kept.offer(
        signed(
            act(
                Kind::Admit,
                Subject::Device,
                second_id,
                Body::Admission(second),
            ),
            &[&anna],
        ),
        NOW,
        &Limits::default(),
    )
    .expect("the second router");
    for kind in [Kind::Lock, Kind::Revoke] {
        kept.offer(
            signed(bare(kind, Subject::Device, laptop), &[&anna]),
            NOW,
            &Limits::default(),
        )
        .expect("the laptop's lock and revoke");
    }
    let weights: Vec<u64> = kept.read().made.iter().map(|made| made.weight).collect();
    assert_eq!(
        weights,
        [1, 1, 1, 1, 1, 1, 0],
        "the revoke of a locked laptop weighs nothing"
    );
    let first = kept
        .offer(
            signed(bare(Kind::Lock, Subject::Device, router), &[&anna]),
            NOW,
            &Limits::default(),
        )
        .expect("the first router");
    assert_eq!(first.alarms, []);
    let alarmed = kept
        .offer(
            signed(bare(Kind::Lock, Subject::Device, second_id), &[&anna]),
            NOW + 60_000,
            &Limits::default(),
        )
        .expect("the second router: logged, never refused");
    assert_eq!(
        alarmed
            .alarms
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["alarm infrastructure_locks actor day 2 1"]
    );
    let read = kept::read(directory.path(), PROJECT, &[verifier(1)]).expect("read");
    let last = read.entries.last().expect("an entry");
    assert_eq!(last.alarms, alarmed.alarms, "every reader sees the alarm");
}

#[test]
fn the_register_names_its_recovery_key_so_that_its_history_replays_from_the_log_alone() {
    let directory = tempfile::tempdir().expect("a directory");
    let (anna, recovery, ben, replacing) = (key(), key(), key(), key());
    let mut kept = begun(directory.path(), &anna, &recovery);
    assert_eq!(kept.register().recovery(), Some(&public(&recovery)));
    // From one person to two by the recovery key, then the recovery key
    // replaced by itself: the grant it signed stays the register's.
    let granted = grant(
        kept.register(),
        &ben,
        BEN,
        atomos_vault::administrator::rights::Grants::full(),
    );
    kept.offer(signed(granted, &[&recovery]), NOW, &Limits::default())
        .expect("Ben, by the recovery key");
    let named = common::recovery(kept.register(), &replacing);
    // Counted as an administrator added (0097).
    let logged = kept
        .offer(signed(named, &[&recovery]), NOW, &Limits::default())
        .expect("the recovery key replaced by the one before");
    assert_eq!(
        kept.read().made[usize::try_from(logged.index).expect("an index")].class,
        Class::AdministratorGrants
    );
    let read = kept::read(directory.path(), PROJECT, &[verifier(1)]).expect("read again");
    assert_eq!(read.register.recovery(), Some(&public(&replacing)));
    assert_eq!(read.register.persons(), 2);
    // The key before signs nothing now.
    let laptop = read
        .register
        .named("laptop-1", &[Subject::Device])
        .map(|(id, _)| *id)
        .expect("laptop-1");
    assert!(matches!(
        kept.offer(
            signed(bare(Kind::Lock, Subject::Device, laptop), &[&recovery]),
            NOW,
            &Limits::default()
        ),
        Err(Error::Refused(
            atomos_register::standing::Refusal::Stranger { .. }
        ))
    ));
}

#[test]
fn an_expired_key_past_its_grace_is_not_renewed_by_itself() {
    let directory = tempfile::tempdir().expect("a directory");
    let (anna, recovery, renewed) = (key(), key(), key());
    let mut kept = begun(directory.path(), &anna, &recovery);
    let full = atomos_vault::administrator::rights::Grants::full();
    // Anna's key expires on 2027-12-25 and renews itself until the day
    // before 2028-01-24, thirty days later (Q-389).
    let until: u64 = 1_832_284_800_000;
    let renewal = |register: &atomos_register::standing::Register| {
        common::renewal(register, (&anna, &renewed), ANNA, full.clone())
    };
    let refused = kept
        .weigh(
            &signed(renewal(kept.register()), &[&anna]),
            until,
            &Limits::default(),
        )
        .expect_err("past its grace");
    assert_eq!(
        atomos_error::said(&refused),
        format!(
            "{} expired on 2027-12-25 and renewed itself until the day before 2028-01-24: a key \
             past that renews itself no longer, and four eyes holding `full` -- or the recovery \
             key -- renew it",
            public(&anna).fingerprint()
        )
    );
    // The day before, it renews itself.
    assert!(
        kept.weigh(
            &signed(renewal(kept.register()), &[&anna]),
            until - 1,
            &Limits::default()
        )
        .is_ok_and(|(signers, _)| signers.own)
    );
    // Past it, the recovery key renews it, as four eyes.
    let act = renewal(kept.register());
    let logged = kept
        .offer(signed(act, &[&recovery]), until, &Limits::default())
        .expect("renewed by the recovery key");
    assert!(!logged.signers.own);
    assert_eq!(
        kept.register()
            .administrator(&public(&anna))
            .map(|administrator| administrator.standing),
        Some(Standing::Removed)
    );
    assert_eq!(
        kept.register()
            .administrator(&public(&renewed))
            .map(|administrator| (administrator.person, administrator.standing)),
        Some((ANNA, Standing::Admitted))
    );
}

#[test]
fn a_log_whose_entry_the_register_s_rule_refuses_or_that_does_not_read_is_no_register() {
    let anna = key();
    for (bytes, expected) in [
        (
            // A lock signed by nobody on the list: the first entry.
            {
                let (id, _) = admission(Subject::Device, "laptop-1", None, Role::Endpoint, None);
                Entry {
                    logged: NOW,
                    alarms: Vec::new(),
                    act: signed(bare(Kind::Lock, Subject::Device, id), &[&anna]),
                }
                .text()
                .into_bytes()
            },
            "entry 0 of the register is refused by the register's own rule",
        ),
        (
            b"atomos-register-entry\nlogged now\n".to_vec(),
            "entry 0 of the register does not read: line 2 of the entry is not the time it was \
             logged, `logged <milliseconds since the epoch>`",
        ),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let mut log = Log::open(
            Directory::open(directory.path()).expect("a store"),
            signer(1),
            &origin(PROJECT),
        )
        .expect("a log");
        log.append(&[bytes.as_slice()], None).expect("appended");
        drop(log);
        let refused = Kept::open(directory.path(), signer(1), PROJECT).expect_err("no register");
        assert!(
            atomos_error::said(&refused).starts_with(expected),
            "{}",
            atomos_error::said(&refused)
        );
        let read = kept::read(directory.path(), PROJECT, &[verifier(1)])
            .expect_err("no register to read either");
        assert!(atomos_error::said(&read).starts_with(expected));
    }
}

#[test]
fn a_register_that_is_no_directory_is_said_where_it_is() {
    let directory = tempfile::tempdir().expect("a directory");
    let file = directory.path().join("register");
    std::fs::write(&file, b"no directory").expect("a file");
    let refused = kept::read(&file, PROJECT, &[verifier(1)]).expect_err("a file");
    assert!(
        atomos_error::said(&refused).starts_with(&format!(
            "the register's store at {} cannot be opened",
            file.display()
        )),
        "{}",
        atomos_error::said(&refused)
    );
    let refused = Kept::open(&file, signer(1), PROJECT).expect_err("a file");
    assert!(matches!(refused, Error::Store { .. }));
}

/// Verifies: D-20261225-0413-3. Technique: partition. Oracle:
/// specification.
///
/// No log -- no directory, or one that holds no head -- is read as no
/// register, never as an empty one; a keeper that knows a register was
/// begun reopens it and begins none where none is, making nothing in it,
/// not even its writer's lock; where
/// one is, it reads it whole and writes on.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn where_no_log_is_nothing_is_read_and_a_reopening_begins_none() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("register");
    let absent = |refused: Error| {
        assert!(
            matches!(&refused, Error::Absent { path } if *path == root.display().to_string()),
            "{refused:?}"
        );
        assert_eq!(
            atomos_error::said(&refused),
            format!("the register's store at {} holds no log", root.display())
        );
    };
    absent(kept::read(&root, PROJECT, &[verifier(1)]).expect_err("no directory"));
    absent(Kept::reopen(&root, signer(1), PROJECT).expect_err("no directory"));
    assert!(!root.exists());

    std::fs::create_dir(&root).expect("made");
    absent(kept::read(&root, PROJECT, &[verifier(1)]).expect_err("no head"));
    absent(Kept::reopen(&root, signer(1), PROJECT).expect_err("no head"));
    // Nothing made in it: no head, nor the writer's lock or staging.
    assert_eq!(std::fs::read_dir(&root).expect("listed").count(), 0);

    // A head that cannot be read is no head that is not there.
    std::fs::create_dir(root.join("checkpoint")).expect("in the way");
    let refused = kept::read(&root, PROJECT, &[verifier(1)]).expect_err("unread");
    assert!(matches!(refused, Error::Store { .. }), "{refused:?}");
    std::fs::remove_dir(root.join("checkpoint")).expect("out of the way");

    let (anna, recovery) = (key(), key());
    drop(begun(&root, &anna, &recovery));
    // A store its writer cannot write: its opening writes nothing in it
    // (the one replacement stages beside each key, not in a directory of
    // its own), so the first append is refused, and the register is as it
    // was.
    let mode = |bits| std::os::unix::fs::PermissionsExt::from_mode(bits);
    std::fs::set_permissions(&root, mode(0o555)).expect("read-only");
    let mut unwritable = Kept::reopen(&root, signer(1), PROJECT).expect("reopened, to read");
    let laptop = unwritable
        .register()
        .named("laptop-1", &[Subject::Device])
        .map(|(id, _)| *id)
        .expect("admitted");
    let refused = unwritable
        .offer(
            signed(bare(Kind::Lock, Subject::Device, laptop), &[&anna]),
            NOW,
            &Limits::default(),
        )
        .expect_err("not writable");
    drop(unwritable);
    std::fs::set_permissions(&root, mode(0o755)).expect("writable");
    assert!(matches!(refused, Error::Log(_)), "{refused:?}");
    let mut reopened = Kept::reopen(&root, signer(1), PROJECT).expect("reopened");
    assert_eq!(reopened.read().checkpoint.size, 4);
    reopened
        .offer(
            signed(bare(Kind::Lock, Subject::Device, laptop), &[&anna]),
            NOW,
            &Limits::default(),
        )
        .expect("logged");
    assert_eq!(
        kept::read(&root, PROJECT, &[verifier(1)])
            .expect("it reads")
            .checkpoint
            .size,
        5
    );
    // Let go; another key's: refused as the head is not its, as an
    // opening is.
    drop(reopened);
    assert!(matches!(
        Kept::reopen(&root, signer(2), PROJECT),
        Err(Error::Log(_))
    ));
}

/// Verifies: the coordinator's ruling of 2026-12-29 on a register's floor
/// (brief registerbegunsealed, the addendum of 2026-12-30 03:37).
/// Technique: state-transition. Oracle: specification.
///
/// The writer's head, as its signed note, is a checkpoint of its log by its
/// key, and every register read after it extends it: one of the same size
/// and one longer. A copy of it from before its newest acts is shorter than
/// the checkpoint held and refused as put back; another register of the
/// same key, as long or longer, whose first acts are others, refused as a
/// fork; and an empty checkpoint held is extended by every register.
#[test]
fn a_register_extends_the_highest_checkpoint_held_and_one_put_back_or_another_does_not() {
    let directory = tempfile::tempdir().expect("a directory");
    let (anna, recovery) = (key(), key());
    let root = directory.path().join("register");
    let kept = Kept::open(&root, signer(1), PROJECT).expect("begun");
    let empty = checkpoint::verified(kept.note(), PROJECT, &[verifier(1)]).expect("the head");
    assert_eq!(empty.size, 0);
    drop(kept);
    let mut kept = begun(&root, &anna, &recovery);
    // A copy of the register as it was before its last act.
    let before = directory.path().join("before");
    std::fs::create_dir(&before).expect("made");
    let laptop = kept
        .register()
        .named("laptop-1", &[Subject::Device])
        .map(|(id, _)| *id)
        .expect("admitted");
    for item in std::fs::read_dir(&root).expect("listed") {
        let item = item.expect("an item");
        copy(&item.path(), &before.join(item.file_name()));
    }
    kept.offer(
        signed(bare(Kind::Lock, Subject::Device, laptop), &[&anna]),
        NOW,
        &Limits::default(),
    )
    .expect("a lock");
    let held = checkpoint::verified(kept.note(), PROJECT, &[verifier(1)]).expect("the head");
    assert_eq!(held.size, 5);
    let read = kept::read(&root, PROJECT, &[verifier(1)]).expect("it reads");
    read.extends(&held).expect("the register as held");
    read.extends(&empty).expect("every register extends none");
    let shorter = kept::read(&before, PROJECT, &[verifier(1)]).expect("the copy reads");
    assert!(
        matches!(
            shorter.extends(&held),
            Err(Error::Rollback { kept: 5, found: 4 })
        ),
        "{:?}",
        shorter.extends(&held)
    );
    let said = shorter.extends(&held).expect_err("put back").to_string();
    assert_eq!(
        said,
        "the register shown holds 4 acts, and the highest checkpoint of it held 5: a copy of it \
         older than its newest acts was put back, which undoes them"
    );
    // Another register of the same key, begun anew: as long, others' acts.
    drop(kept);
    let other = directory.path().join("other");
    let mut anew = begun(&other, &anna, &recovery);
    anew.offer(
        signed(bare(Kind::Revoke, Subject::Device, laptop), &[&anna]),
        NOW,
        &Limits::default(),
    )
    .expect("a revocation");
    let forked = kept::read(&other, PROJECT, &[verifier(1)]).expect("it reads");
    let refused = forked.extends(&held).expect_err("another register");
    assert!(matches!(refused, Error::Fork { kept: 5 }), "{refused:?}");
    assert_eq!(
        refused.to_string(),
        "the register shown does not extend the 5 acts of the highest checkpoint of it held: its \
         first acts are others than those it was signed over"
    );
}

/// Every file under `from` copied to `to`, a directory's whole.
fn copy(from: &std::path::Path, to: &std::path::Path) {
    if from.is_dir() {
        std::fs::create_dir_all(to).expect("a directory");
        for item in std::fs::read_dir(from).expect("listed") {
            let item = item.expect("an item");
            copy(&item.path(), &to.join(item.file_name()));
        }
    } else {
        std::fs::copy(from, to).expect("copied");
    }
}

#[test]
fn an_admission_made_against_a_checkpoint_the_register_never_certified_is_refused() {
    // Requirement: an admission atomos Setup makes names the register's
    // checkpoint its bundle carried, and the writer logs it only where its
    // own log certified that checkpoint (decision 0379 item 16: the state
    // Setup acted on is bound into the `enrol`-signed act). Technique:
    // partition of the named head -- none, one of the log's own heads, a
    // root changed, a size past the log's, a size of the log's with
    // another size's root. Oracle: the log's own tree (`Reader::root`).
    let directory = tempfile::tempdir().expect("a directory");
    let (anna, recovery) = (key(), key());
    let mut kept = begun(directory.path(), &anna, &recovery);
    let admitted = |name: &str, head: Option<checkpoint::Head>| {
        let (id, mut admitted) =
            admission(Subject::Device, name, Some("berlin"), Role::Endpoint, None);
        admitted.checkpoint = head;
        signed(
            act(Kind::Admit, Subject::Device, id, Body::Admission(admitted)),
            &[&anna],
        )
    };
    // A head the log certified, then one entry more.
    let earlier = checkpoint::Head::of(&kept.read().checkpoint);
    kept.offer(admitted("first", None), NOW, &Limits::default())
        .expect("an admission");
    let held = kept.read().checkpoint.clone();
    // The head as its writer signed it, which a bundle carries: the note
    // the store keeps, verified by the writer's key.
    assert_eq!(
        kept.read().note,
        std::fs::read_to_string(directory.path().join(atomos_ledger::store::HEAD))
            .expect("the store's head")
    );
    assert_eq!(
        checkpoint::verified(&kept.read().note, PROJECT, &[verifier(1)]).expect("verified"),
        held
    );
    let mut changed = checkpoint::Head::of(&held);
    changed.root[0] ^= 1;
    let past = checkpoint::Head {
        size: held.size + 1,
        root: held.root,
    };
    let mixed = checkpoint::Head {
        size: held.size,
        root: earlier.root,
    };
    for (name, head, says) in [
        (
            "changed",
            changed,
            format!("its log's tree has another root at {} entries", held.size),
        ),
        ("past", past, format!("its log holds {} entries", held.size)),
        (
            "mixed",
            mixed,
            format!("its log's tree has another root at {} entries", held.size),
        ),
    ] {
        let size = kept.read().checkpoint.size;
        let refused = kept
            .offer(admitted(name, Some(head)), NOW, &Limits::default())
            .expect_err("never certified");
        let said = atomos_error::said(&refused);
        assert!(
            matches!(refused, Error::Uncertified { head: named, .. } if named == head)
                && said.contains("which this register never certified")
                && said.contains(&says),
            "{name}: {said}"
        );
        assert_eq!(
            kept.read().checkpoint.size,
            size,
            "{name}: nothing appended"
        );
    }
    // The newest head, an earlier one and none: each logged.
    for (name, head) in [
        ("newest", Some(checkpoint::Head::of(&held))),
        ("earlier", Some(earlier)),
        ("none", None),
    ] {
        let logged = kept
            .offer(admitted(name, head), NOW, &Limits::default())
            .expect(name);
        let Body::Admission(written) = &kept.read().entries
            [usize::try_from(logged.index).expect("small")]
        .act
        .act()
        .body
        else {
            panic!("{name}: an admission");
        };
        assert_eq!(written.checkpoint, head, "{name}: logged as it was named");
    }
}

#[test]
fn an_admission_names_the_list_entry_of_the_key_that_signed_it() {
    // Requirement: the device part of an admission made in Setup names the
    // administrator list's entry of the key that made it (roadmap M8.14),
    // and the writer holds it to the act's first signature. Technique: the
    // signer's entry, another listed key's, and an act without a device
    // part. Oracle: the register's `key_id` of the signer.
    use atomos_register::device::{Device, Endorsement};
    let directory = tempfile::tempdir().expect("a directory");
    let (anna, recovery) = (key(), key());
    let mut kept = begun(directory.path(), &anna, &recovery);
    // Made against the register's newest checkpoint, as Setup makes it.
    let head = checkpoint::Head::of(&kept.read().checkpoint);
    let admitted = |name: &str, under: atomos_register::identity::Id| {
        let (id, mut admitted) =
            admission(Subject::Device, name, Some("berlin"), Role::Endpoint, None);
        admitted.checkpoint = Some(head);
        admitted.device = Some(Device {
            machine: [0x11; 16],
            endorsement: Endorsement::Unverified,
            handle: 0x8100_0001,
            storage: vec![6; 3],
            attestation: vec![7; 3],
            under,
            escrow: [9; 32],
            unlock: [10; 32],
            quote: vec![11; 3],
            signature: vec![12; 3],
        });
        signed(
            act(Kind::Admit, Subject::Device, id, Body::Admission(admitted)),
            &[&anna],
        )
    };
    let annas = kept.register().key_id(&public(&anna));
    let recoverys = kept.register().key_id(&public(&recovery));
    let size = kept.read().checkpoint.size;
    let refused = kept
        .offer(admitted("other", recoverys), NOW, &Limits::default())
        .expect_err("another entry");
    assert!(
        matches!(&refused, Error::Under { under, signer, .. } if *under == recoverys && *signer == annas),
        "{}",
        atomos_error::said(&refused)
    );
    let said = refused.to_string();
    assert!(
        said.starts_with(&format!(
            "the admission names the list entry {recoverys} as the key that made it, and it was \
             made by {}",
            public(&anna).fingerprint()
        )),
        "{said}"
    );
    assert_eq!(kept.read().checkpoint.size, size, "nothing appended");
    kept.offer(admitted("own", annas), NOW, &Limits::default())
        .expect("its signer's entry");
}
