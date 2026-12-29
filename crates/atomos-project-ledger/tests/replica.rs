// SPDX-License-Identifier: Apache-2.0

//! A replica of the project ledger: made, appended to, opened, and its
//! refusals of a rollback and a fork (research `project-store.md` §6.6,
//! §6.7, §11; decision 0349), its entries judged against the project's
//! admission register (decision 0379).

mod common;

use std::fs;
use std::path::Path;

use atomos_ledger::key::{Composite, Verifier};
use atomos_ledger::log::{Log, Reader};
use atomos_ledger::proof;
use atomos_ledger::store::Directory;
use atomos_project_ledger::entry::{Body, Seen};
use atomos_project_ledger::kind::Kind;
use atomos_project_ledger::replica::{Behind, ENDING, Error, Replica, Trust, Writer, origin};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_vault::administrator::PrivateKey;

use common::{ORIGIN, Office, TODAY, entry_on, fields, signed, signer_of};

/// The trust the project's vault keeps of a ledger signed by the key
/// `signer_of(1)`, the highest checkpoint its writer kept `held`: the
/// origin, keys and checkpoint no replica's directory says.
fn trust(held: &str) -> Trust {
    Trust {
        origin: ORIGIN.to_owned(),
        keys: vec![Verifier::of(&signer_of(1)).expect("a key")],
        held: held.to_owned(),
    }
}

/// The trust of `writer`'s ledger, its head the highest checkpoint kept, as
/// its caller keeps it in the project's vault after every append.
fn kept(writer: &Writer<Composite>) -> Trust {
    trust(writer.note())
}

/// A replica in `root` begun by Anna, the lone administrator of the
/// register `office`, with an incident she opened: the writer and her key.
fn begun(root: &Path, office: &Office) -> (Writer<Composite>, PrivateKey) {
    let mut writer = Writer::create(root, ORIGIN, signer_of(1), office.read()).expect("made");
    let anna = office.anna.clone();
    let entry = entry_on(writer.state(), TODAY, fields(Kind::IncidentOpen));
    writer
        .append(&signed(&entry, &[&anna]))
        .expect("Anna's incident");
    (writer, anna)
}

/// An incident's event recorded by `owner` at the writer's head, saying
/// `what`.
fn recorded(writer: &mut Writer<Composite>, owner: &PrivateKey, what: &str) {
    let body = Body::Fields {
        kind: Kind::IncidentRecord,
        fields: vec![atomos_statement::Field::new("event", what).expect("a field")],
    };
    let entry = entry_on(writer.state(), TODAY, body);
    writer.append(&signed(&entry, &[owner])).expect("recorded");
}

/// Every file under `from` copied to `to`.
fn copied(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("a directory");
    for item in fs::read_dir(from).expect("a directory") {
        let item = item.expect("an item");
        let target = to.join(item.file_name());
        if item.file_type().expect("a type").is_dir() {
            copied(&item.path(), &target);
        } else {
            fs::copy(item.path(), target).expect("copied");
        }
    }
}

#[test]
fn a_replica_lies_beside_the_project_s_file_and_never_in_its_cache() {
    // Technique: known answer; oracle: research `project-store.md` §6.1 --
    // "never inside the cache under `.atomos/`".
    let replica = Path::new("atomos.project.yaml").with_extension(ENDING);
    assert_eq!(replica, Path::new("atomos.project.store"));
}

#[test]
fn a_ledger_s_origin_is_its_project_s_as_the_register_s_is() {
    // Technique: known answer; oracle: the register's origin,
    // `atomos-register/<project>`, and the ledger's beside it.
    assert_eq!(origin("office"), ORIGIN);
    assert_eq!(
        atomos_register::checkpoint::origin("office"),
        "atomos-register/office"
    );
}

/// A reader of the log in `root`, held to the key `signer_of(1)`.
fn reader(root: &Path) -> Reader<Directory> {
    Reader::open(
        Directory::read_only(&root.join("ledger")).expect("a store"),
        ORIGIN,
        &[Verifier::of(&signer_of(1)).expect("a key")],
    )
    .expect("a reader")
}

#[test]
fn what_a_writer_appends_a_reader_opens_verified_whole() {
    // Technique: state transition through make, append, reopen; oracle:
    // §6.3 -- every replica verifies every entry it receives.
    let root = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    let (mut writer, first) = begun(root.path(), &office);
    recorded(&mut writer, &first, "opened");
    let held = kept(&writer);
    drop(writer);
    let replica = Replica::open(root.path(), &held, office.read()).expect("it opens");
    assert_eq!(replica.entries().len(), 2);
    assert_eq!(replica.checkpoint().size, 2);
    assert_eq!(replica.checkpoint().root, replica.state().root());
    assert_eq!(replica.entries()[1].entry.kind(), Kind::IncidentRecord);
    let mut writer = Writer::open(root.path(), signer_of(1), &held, office.read())
        .expect("its writer opens it again");
    assert_eq!(writer.state().position(), 2);
    recorded(&mut writer, &first, "assessed");
    // An entry that does not hold is refused, and nothing is written.
    let entry = entry_on(writer.state(), TODAY, fields(Kind::LockRaise));
    let error = writer
        .append(&signed(&entry, &[&first]))
        .expect_err("refused");
    assert!(
        matches!(error, Error::Refused(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        Replica::open(root.path(), &kept(&writer), office.read())
            .expect("it opens")
            .entries()
            .len(),
        3
    );
    let error =
        Writer::create(root.path(), ORIGIN, signer_of(1), office.read()).expect_err("made already");
    assert!(
        matches!(error, Error::Made { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_rewritten_directory_with_its_own_key_is_refused_saying_what_differs() {
    // Breaker of the security finding 1 of 2026-12-29: a replica's trust
    // read from its own directory let whoever rewrote the directory
    // replace the trust and roll the history back. Technique: error
    // guessing (the directory rewritten with a ledger of another key, of
    // another origin, and with the right key's older copy); oracle: the
    // coordinator's ruling of 2026-12-29 on decision 0349 -- the trust is
    // the project's vault's alone, a replica that does not match it is
    // refused with what differs, and one under the highest checkpoint held
    // is put back.
    let root = tempfile::tempdir().expect("a directory");
    let earlier = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    let (mut writer, first) = begun(root.path(), &office);
    copied(root.path(), earlier.path());
    recorded(&mut writer, &first, "opened");
    recorded(&mut writer, &first, "contained");
    let held = kept(&writer);
    drop(writer);
    // Rewritten by whoever holds another key: an empty ledger of its own.
    fs::remove_dir_all(root.path().join("ledger")).expect("rewritten");
    drop(Writer::create(root.path(), ORIGIN, signer_of(2), office.read()).expect("their own"));
    let ours = Verifier::of(&signer_of(1)).expect("a key");
    let theirs = Verifier::of(&signer_of(2)).expect("a key");
    for error in [
        Replica::open(root.path(), &held, office.read()).expect_err("another key"),
        Writer::open(root.path(), signer_of(1), &held, office.read()).expect_err("another key"),
    ] {
        let said = atomos_error::said(&error);
        assert!(matches!(error, Error::Untrusted(_)), "{said}");
        assert!(
            said.contains(&format!(
                "holds a head signed by {ORIGIN}+{:08x}, and the project's vault trusts the log \
                 {ORIGIN} signed by {ORIGIN}+{:08x}",
                theirs.id(),
                ours.id()
            )),
            "{said}"
        );
        assert!(
            said.ends_with("no key the reader trusts signed the checkpoint"),
            "{said}"
        );
    }
    // Rewritten as another log's, by the right key: its origin differs.
    fs::remove_dir_all(root.path().join("ledger")).expect("rewritten");
    drop(
        Writer::create(
            root.path(),
            "atomos-project/other",
            Composite::new(
                "atomos-project/other",
                &atomos_secret::Key::new(Box::new([1; 32])),
            )
            .expect("a key"),
            office.read(),
        )
        .expect("another log"),
    );
    let error = Replica::open(root.path(), &held, office.read()).expect_err("another log");
    assert!(
        atomos_error::said(&error).contains("signed by atomos-project/other+"),
        "{}",
        atomos_error::said(&error)
    );
    // The right key's own older copy put back: under the highest
    // checkpoint the vault holds.
    let error = Replica::open(earlier.path(), &held, office.read()).expect_err("put back");
    assert!(
        matches!(error, Error::Rollback { kept: 3, found: 1 }),
        "{}",
        atomos_error::said(&error)
    );
    // Its directory says nothing of what it is trusted by: the log alone.
    let mut names: Vec<_> = fs::read_dir(earlier.path())
        .expect("listed")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    names.sort();
    assert_eq!(names, ["ledger"]);
}

#[test]
fn rollback_refused_a_ledger_shorter_than_the_one_verified() {
    // Breaker of `store:rollback-refused` (research `project-store.md`
    // §11): served a ledger shorter than its checkpoint, a replica refuses
    // it. Technique: state transition (a copy put back); oracle: §6.7 --
    // "a shorter or inconsistent ledger is refused, at the highest
    // priority".
    let root = tempfile::tempdir().expect("a directory");
    let earlier = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    let (mut writer, first) = begun(root.path(), &office);
    copied(root.path(), earlier.path());
    recorded(&mut writer, &first, "opened");
    recorded(&mut writer, &first, "contained");
    let held = kept(&writer);
    // The ledger put back under the checkpoint held since.
    let error = Replica::open(earlier.path(), &held, office.read()).expect_err("put back");
    assert!(
        matches!(error, Error::Rollback { kept: 3, found: 1 }),
        "{}",
        atomos_error::said(&error)
    );
    // And shown the shorter ledger, the longer replica refuses it.
    let replica = Replica::open(root.path(), &held, office.read()).expect("it opens");
    let error = replica
        .received(&reader(earlier.path()))
        .expect_err("shorter");
    assert!(
        matches!(error, Error::Rollback { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn fork_detected_two_appends_after_one_checkpoint() {
    // Breaker of `store:fork-detected` (research `project-store.md` §11):
    // a remote that shows two replicas different appends after the same
    // checkpoint is refused when their views meet. Technique: state
    // transition (two writers from one copy); oracle: §6.7.
    let one = tempfile::tempdir().expect("a directory");
    let other = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    let (writer, first) = begun(one.path(), &office);
    let held = kept(&writer);
    drop(writer);
    copied(one.path(), other.path());
    let mut writer = Writer::open(one.path(), signer_of(1), &held, office.read()).expect("opens");
    recorded(&mut writer, &first, "one side");
    let ones = kept(&writer);
    drop(writer);
    let mut forked = Writer::open(other.path(), signer_of(1), &held, office.read()).expect("opens");
    recorded(&mut forked, &first, "the other side");
    recorded(&mut forked, &first, "and on");
    let others = kept(&forked);
    drop(forked);
    let replica = Replica::open(one.path(), &ones, office.read()).expect("it opens");
    let error = replica.received(&reader(other.path())).expect_err("a fork");
    assert!(
        matches!(error, Error::Fork { kept: 2 }),
        "{}",
        atomos_error::said(&error)
    );
    // The fork's checkpoint held over the other side's ledger is refused
    // too.
    let error = Replica::open(one.path(), &others, office.read()).expect_err("not this ledger's");
    assert!(
        matches!(error, Error::Rollback { .. } | Error::Fork { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_ledger_that_extends_the_replica_s_is_received_entry_by_entry() {
    // Technique: state transition; oracle: §6.6 -- a remote "is verified
    // like any remote": its extension proven consistent, every entry
    // beyond the replica's verified at its position.
    let one = tempfile::tempdir().expect("a directory");
    let other = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    let (writer, first) = begun(one.path(), &office);
    let held = kept(&writer);
    drop(writer);
    copied(one.path(), other.path());
    let mut ahead = Writer::open(other.path(), signer_of(1), &held, office.read()).expect("opens");
    recorded(&mut ahead, &first, "opened");
    drop(ahead);
    let replica = Replica::open(one.path(), &held, office.read()).expect("it opens");
    let state = replica
        .received(&reader(other.path()))
        .expect("an extension");
    assert_eq!(state.position(), 2);
    // An entry the engine took that the ledger does not: appended by a
    // writer that skipped the verification, refused where it is received.
    let mut log = Log::open(
        Directory::open(&other.path().join("ledger")).expect("a store"),
        signer_of(1),
        ORIGIN,
    )
    .expect("the log");
    log.append(&[b"no statement\n"], None)
        .expect("the engine takes any bytes");
    drop(log);
    let error = replica
        .received(&reader(other.path()))
        .expect_err("refused");
    assert!(
        matches!(error, Error::Refused(_)),
        "{}",
        atomos_error::said(&error)
    );
    // The same replica shown itself: nothing new, nothing refused.
    let itself = replica.received(&reader(one.path())).expect("itself");
    assert_eq!(itself.position(), 1);
}

#[test]
fn every_consistency_proof_between_two_checkpoints_of_a_ledger_verifies() {
    // Technique: property over every pair of a generated ledger's sizes;
    // oracle: RFC 9162 section 2.1.4.2 -- every earlier head of an
    // append-only log is consistent with every later one.
    let root = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    let (mut writer, first) = begun(root.path(), &office);
    let mut roots = vec![writer.state().root()];
    for event in 0..12 {
        recorded(&mut writer, &first, &format!("event {event}"));
        roots.push(writer.state().root());
    }
    let held = kept(&writer);
    drop(writer);
    let replica = Replica::open(root.path(), &held, office.read()).expect("it opens");
    let reader = reader(root.path());
    assert_eq!(replica.state().root(), roots[12]);
    for first_size in 1..=13_u64 {
        for second_size in first_size..=13 {
            let proof = reader
                .consistency(first_size, second_size)
                .expect("a proof");
            let at = |size: u64| roots[usize::try_from(size - 1).expect("small")];
            proof::verify_consistency(
                first_size,
                second_size,
                &at(first_size),
                &at(second_size),
                &proof,
            )
            .expect("consistent");
        }
    }
}

#[test]
fn a_trust_or_a_store_that_does_not_hold_is_refused_with_why() {
    // Technique: equivalence classes of a damaged trust and store; oracle:
    // the coordinator's ruling of 2026-12-29 on decision 0349 -- the
    // highest checkpoint held is a checkpoint of the trusted log by a
    // trusted key, and the writer's own key is the one the head was signed
    // with.
    let root = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    let (writer, _) = begun(root.path(), &office);
    let held = kept(&writer);
    drop(writer);
    let error =
        Replica::open(root.path(), &trust("nothing\n"), office.read()).expect_err("no checkpoint");
    assert!(
        matches!(error, Error::Held { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let error =
        Replica::open(&root.path().join("nowhere"), &held, office.read()).expect_err("no replica");
    assert!(
        matches!(error, Error::File { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let error = Writer::open(
        &root.path().join("nowhere"),
        signer_of(1),
        &held,
        office.read(),
    )
    .expect_err("no replica");
    assert!(
        matches!(error, Error::Absent { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!root.path().join("nowhere").exists());
    let error =
        Writer::open(root.path(), signer_of(2), &held, office.read()).expect_err("another signer");
    assert!(
        matches!(error, Error::Log(_)),
        "{}",
        atomos_error::said(&error)
    );
    // A log's store that is no directory.
    moved(
        Name::path(&root.path().join("ledger")),
        Name::path(&root.path().join("ledger.moved")),
        Existing::Refused,
    )
    .expect("moved");
    fs::write(root.path().join("ledger"), "").expect("a file");
    for error in [
        Replica::open(root.path(), &held, office.read()).expect_err("no store"),
        Writer::open(root.path(), signer_of(1), &held, office.read()).expect_err("no store"),
    ] {
        assert!(
            matches!(error, Error::File { .. }),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn an_entry_appended_whose_head_was_not_kept_is_verified_from_the_one_kept_before() {
    // Technique: fault injection (the writer's caller keeps no head after
    // an append, as a vault not written leaves it); oracle: decision 0349
    // -- the entry is appended, and the next opening verifies it as an
    // extension of the highest checkpoint held before.
    let root = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    let (mut writer, first) = begun(root.path(), &office);
    let before = kept(&writer);
    let entry = entry_on(writer.state(), TODAY, fields(Kind::IncidentOpen));
    writer.append(&signed(&entry, &[&first])).expect("appended");
    drop(writer);
    assert_eq!(
        Replica::open(root.path(), &before, office.read())
            .expect("it opens")
            .entries()
            .len(),
        2
    );
}

#[test]
fn an_empty_replica_opens_and_takes_a_ledger_whole() {
    // Technique: boundary value (the empty checkpoint); oracle: §6.6 --
    // a replica that verified nothing yet takes every entry of a ledger
    // shown it, each verified at its position.
    let empty = tempfile::tempdir().expect("a directory");
    let full = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    let made = Writer::create(empty.path(), ORIGIN, signer_of(1), office.read()).expect("made");
    let held = kept(&made);
    drop(made);
    let (writer, _) = begun(full.path(), &office);
    drop(writer);
    let replica = Replica::open(empty.path(), &held, office.read()).expect("it opens");
    assert_eq!(
        (replica.state().position(), replica.entries().len()),
        (0, 0)
    );
    let state = replica.received(&reader(full.path())).expect("taken whole");
    assert_eq!(state.position(), 1);
    assert_eq!(state.named(), office.size());
}

#[test]
fn a_replica_is_not_made_where_its_store_cannot_be() {
    // Technique: error guessing (a file where the replica's directory
    // would be); oracle: the writer's contract -- [`Error::File`] with
    // the path it could not make.
    let office = Office::founded("2026-12-20");
    let directory = tempfile::tempdir().expect("a directory");
    let file = directory.path().join("a file");
    fs::write(&file, "").expect("a file");
    let root = file.join("replica");
    let error = Writer::create(&root, ORIGIN, signer_of(1), office.read()).expect_err("refused");
    match &error {
        Error::File { path, .. } => assert_eq!(path, &root.join("ledger")),
        other => panic!("{}", atomos_error::said(other)),
    }
}

#[test]
fn the_writer_appends_nothing_dated_after_tomorrow_by_its_clock() {
    // Technique: boundary values of the day around this machine's date;
    // oracle: decision 0349 -- the writer refuses an entry dated after
    // tomorrow, so that no entry it appends dates every later one ahead.
    let directory = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    let (mut writer, first) = begun(directory.path(), &office);
    let today = atomos_vault::administrator::Day::of(std::time::SystemTime::now());
    let on = |day: atomos_vault::administrator::Day, writer: &Writer<_>| {
        signed(
            &entry_on(writer.state(), &day.to_string(), fields(Kind::IncidentOpen)),
            &[&first],
        )
    };
    let ahead = on(today.days_later(2), &writer);
    let error = writer.append(&ahead).expect_err("refused");
    assert!(
        matches!(error, Error::Ahead { day, .. } if day == today.days_later(2)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(writer.state().position(), 1);
    let tomorrow = on(today.days_later(1), &writer);
    writer.append(&tomorrow).expect("dated tomorrow");
    assert_eq!(
        Replica::open(directory.path(), &kept(&writer), office.read())
            .expect("it opens")
            .entries()
            .len(),
        2
    );
}

#[test]
fn the_writer_appends_only_what_was_judged_against_the_register_s_newest_head_it_holds() {
    // Technique: state transition (the register grows between two
    // openings of the writer); oracle: decision 0349 as amended on
    // 2026-12-27 -- an entry is judged where its writer stands: one judged
    // against an older head than the writer's register holds is refused
    // and nothing written, and the entries before stay as they were judged.
    let directory = tempfile::tempdir().expect("a directory");
    let mut office = Office::founded("2026-12-20");
    let (writer, anna) = begun(directory.path(), &office);
    let older = writer.state().register_head();
    let held = kept(&writer);
    drop(writer);
    let (ben, recovery) = (office.ben.clone(), office.recovery.clone());
    office.grant(
        &ben,
        common::BEN,
        atomos_vault::administrator::rights::Grants::full(),
        &[&recovery],
        "2026-12-21",
    );
    let mut writer =
        Writer::open(directory.path(), signer_of(1), &held, office.read()).expect("opens again");
    assert_eq!(writer.state().register_head(), office.head());
    let mut entry = entry_on(writer.state(), TODAY, fields(Kind::IncidentRecord));
    entry.register = older;
    let error = writer
        .append(&signed(&entry, &[&anna]))
        .expect_err("judged against an older head");
    assert!(
        matches!(error, Error::Stale { named, held } if named == older.size && held == office.size()),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(writer.state().position(), 1);
    recorded(&mut writer, &ben, "Ben's, at the newest head");
    let replica = Replica::open(directory.path(), &kept(&writer), office.read()).expect("it opens");
    assert_eq!(replica.entries().len(), 2);
    assert_eq!(replica.state().named(), office.size());
}

#[test]
fn a_register_that_lags_behind_the_ledger_stops_the_judging_and_refuses_nothing() {
    // Technique: state transition (the ledger opened against the register
    // as it stood before its newest act); oracle: decision 0379 item 8 --
    // staleness is said, never a verdict: the entries before the first
    // that names a head beyond the register held are verified, that one
    // and those after it wait, and nothing is refused; the writer and a
    // ledger received wait for the register.
    let directory = tempfile::tempdir().expect("a directory");
    let other = tempfile::tempdir().expect("a directory");
    let mut office = Office::founded("2026-12-20");
    let before = office.read();
    let (writer, anna) = begun(directory.path(), &office);
    let first = kept(&writer);
    drop(writer);
    copied(directory.path(), other.path());
    let (ben, recovery) = (office.ben.clone(), office.recovery.clone());
    office.grant(
        &ben,
        common::BEN,
        atomos_vault::administrator::rights::Grants::full(),
        &[&recovery],
        "2026-12-21",
    );
    let mut writer =
        Writer::open(directory.path(), signer_of(1), &first, office.read()).expect("opens again");
    recorded(&mut writer, &anna, "at the newest head");
    let held = kept(&writer);
    drop(writer);
    let lagging = Replica::open(directory.path(), &held, before.clone()).expect("it opens");
    let behind = Behind {
        position: 1,
        named: office.size(),
        held: before.checkpoint.size,
        known: true,
    };
    assert_eq!(lagging.behind(), Some(behind));
    assert_eq!(lagging.entries().len(), 1);
    assert_eq!(lagging.state().position(), 1);
    assert_eq!(lagging.checkpoint().size, 2);
    let caught_up = Replica::open(directory.path(), &held, office.read()).expect("it opens");
    assert_eq!(caught_up.behind(), None);
    assert_eq!(caught_up.entries().len(), 2);
    let error = Writer::open(directory.path(), signer_of(1), &held, before.clone())
        .expect_err("the writer waits for the register");
    assert!(
        matches!(error, Error::Behind(found) if found == behind),
        "{}",
        atomos_error::said(&error)
    );
    let shorter = Replica::open(other.path(), &first, before).expect("it opens");
    let error = shorter
        .received(&reader(directory.path()))
        .expect_err("taken once the register is");
    assert!(
        matches!(error, Error::Behind(found) if found == behind),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_stranger_s_entry_naming_a_head_beyond_the_register_is_not_judged_and_no_lag() {
    // Breaker of the security finding 2 of 2026-12-29 at the replica: an
    // entry by a key the register here does not know, naming a register
    // of u64::MAX acts, was said as a register that lags. Technique: error
    // guessing (a log appended to by its engine alone, past the writer);
    // oracle: the coordinator's ruling of 2026-12-29 -- the signer first:
    // a stranger's entry is not judged, never counted, and said apart from
    // a lag.
    let root = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    let (writer, _) = begun(root.path(), &office);
    let state = writer.state().clone();
    drop(writer);
    let mut entry = entry_on(&state, TODAY, fields(Kind::IncidentRecord));
    entry.register = Seen {
        size: u64::MAX,
        root: office.head().root,
    };
    let stranger = common::key();
    let mut log = Log::open(
        Directory::open(&root.path().join("ledger")).expect("a store"),
        signer_of(1),
        ORIGIN,
    )
    .expect("the log");
    log.append(&[signed(&entry, &[&stranger]).as_slice()], None)
        .expect("the engine takes any bytes");
    let held = trust(log.reader().note());
    drop(log);
    let replica = Replica::open(root.path(), &held, office.read()).expect("it opens");
    let behind = Behind {
        position: 1,
        named: u64::MAX,
        held: office.size(),
        known: false,
    };
    assert_eq!(replica.behind(), Some(behind));
    assert_eq!(replica.entries().len(), 1);
    let error =
        Writer::open(root.path(), signer_of(1), &held, office.read()).expect_err("not judged");
    let said = atomos_error::said(&error);
    assert!(
        said.contains("and knows and allows no signer of it: it is not judged"),
        "{said}"
    );
}

#[test]
fn red2_an_entry_by_a_stranger_naming_a_huge_head_stops_neither_judging_nor_the_writer() {
    // Red-before breaker of F1 (old API): a stranger's entry naming
    // u64::MAX, then Anna's: the second should still be judged, and the
    // writer should still open.
    let root = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    let (writer, anna) = begun(root.path(), &office);
    let state = writer.state().clone();
    drop(writer);
    let mut entry = entry_on(&state, TODAY, fields(Kind::IncidentRecord));
    entry.register = Seen {
        size: u64::MAX,
        root: office.head().root,
    };
    let stranger = common::key();
    let mut later = entry_on(&state, TODAY, fields(Kind::IncidentRecord));
    later.body = Body::Fields {
        kind: Kind::IncidentRecord,
        fields: vec![atomos_statement::Field::new("event", "after").expect("a field")],
    };
    let mut log = Log::open(
        Directory::open(&root.path().join("ledger")).expect("a store"),
        signer_of(1),
        ORIGIN,
    )
    .expect("the log");
    log.append(
        &[
            signed(&entry, &[&stranger]).as_slice(),
            signed(&later, &[&anna]).as_slice(),
        ],
        None,
    )
    .expect("the engine takes any bytes");
    let held = trust(log.reader().note());
    drop(log);
    let replica = Replica::open(root.path(), &held, office.read()).expect("it opens");
    assert_eq!(
        replica.entries().len(),
        2,
        "the entry after it was not judged"
    );
    assert!(
        Writer::open(root.path(), signer_of(1), &held, office.read()).is_ok(),
        "the writer is blocked"
    );
}
