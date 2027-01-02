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
use atomos_project_ledger::entry::{Body, Entry, Seen};
use atomos_project_ledger::kind::Kind;
use atomos_project_ledger::replica::{ENDING, Error, Replica, Trust, Writer, origin};
use atomos_project_ledger::verify::Error::{Dated, Waits};
use atomos_project_ledger::verify::{State, Waiting};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_vault::administrator::{Day, PrivateKey};

use common::{ORIGIN, Office, TODAY, entry_on, fields, signed, signer_of, trust};

/// The trust of `writer`'s ledger, its head the highest checkpoint kept, as
/// its caller keeps it in the project's vault after every append.
fn kept(writer: &Writer<Composite>) -> Trust {
    trust(writer.note())
}

/// A replica in `root` begun by Anna, the lone administrator of the
/// register `office`, with an incident she opened: the writer and her key.
fn begun(root: &Path, office: &Office) -> (Writer<Composite>, PrivateKey) {
    let mut writer =
        Writer::create(root, ORIGIN, signer_of(1), office.read(), Day::today()).expect("made");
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
    let mut writer = Writer::open(
        root.path(),
        signer_of(1),
        &held,
        office.read(),
        Day::today(),
    )
    .expect("its writer opens it again");
    assert_eq!(writer.state().position(), 2);
    recorded(&mut writer, &first, "assessed");
    // An entry that does not hold is refused, and nothing is written.
    let entry = entry_on(writer.state(), TODAY, fields(Kind::LockRaise));
    let error = writer
        .append(&signed(&entry, &[&first]))
        .expect_err("refused");
    assert!(
        matches!(error, Error::Unappended(_)),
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
    let error = Writer::create(
        root.path(),
        ORIGIN,
        signer_of(1),
        office.read(),
        Day::today(),
    )
    .expect_err("made already");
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
    drop(
        Writer::create(
            root.path(),
            ORIGIN,
            signer_of(2),
            office.read(),
            Day::today(),
        )
        .expect("their own"),
    );
    let ours = Verifier::of(&signer_of(1)).expect("a key");
    let theirs = Verifier::of(&signer_of(2)).expect("a key");
    for error in [
        Replica::open(root.path(), &held, office.read()).expect_err("another key"),
        Writer::open(
            root.path(),
            signer_of(1),
            &held,
            office.read(),
            Day::today(),
        )
        .expect_err("another key"),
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
            Day::today(),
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
    let mut writer =
        Writer::open(one.path(), signer_of(1), &held, office.read(), Day::today()).expect("opens");
    recorded(&mut writer, &first, "one side");
    let ones = kept(&writer);
    drop(writer);
    let mut forked = Writer::open(
        other.path(),
        signer_of(1),
        &held,
        office.read(),
        Day::today(),
    )
    .expect("opens");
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
    let mut ahead = Writer::open(
        other.path(),
        signer_of(1),
        &held,
        office.read(),
        Day::today(),
    )
    .expect("opens");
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
        matches!(error, Error::Absent { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let error = Writer::open(
        &root.path().join("nowhere"),
        signer_of(1),
        &held,
        office.read(),
        Day::today(),
    )
    .expect_err("no replica");
    assert!(
        matches!(error, Error::Absent { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!root.path().join("nowhere").exists());
    let error = Writer::open(
        root.path(),
        signer_of(2),
        &held,
        office.read(),
        Day::today(),
    )
    .expect_err("another signer");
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
        Writer::open(
            root.path(),
            signer_of(1),
            &held,
            office.read(),
            Day::today(),
        )
        .expect_err("no store"),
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
    let made = Writer::create(
        empty.path(),
        ORIGIN,
        signer_of(1),
        office.read(),
        Day::today(),
    )
    .expect("made");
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
    let error = Writer::create(&root, ORIGIN, signer_of(1), office.read(), Day::today())
        .expect_err("refused");
    match &error {
        Error::File { path, .. } => assert_eq!(path, &root.join("ledger")),
        other => panic!("{}", atomos_error::said(other)),
    }
}

#[test]
fn the_writer_appends_nothing_dated_after_tomorrow_by_its_clock() {
    // Technique: boundary values of the day around the writer's own clock,
    // held at the 24th; oracle: decision 0349 and D-20261231-1241 -- the
    // writer refuses an entry dated after its tomorrow, as every reader
    // does, with the words of an append: nothing is written, and the
    // refusal says the entry's day, the day here and its signer.
    let directory = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    let today = common::day(TODAY);
    let mut writer =
        Writer::create(directory.path(), ORIGIN, signer_of(1), office.read(), today).expect("made");
    let first = office.anna.clone();
    let on = |day: Day, writer: &Writer<_>| {
        signed(
            &entry_on(writer.state(), &day.to_string(), fields(Kind::IncidentOpen)),
            &[&first],
        )
    };
    let ahead = on(today.days_later(2), &writer);
    let error = writer.append(&ahead).expect_err("refused");
    assert_eq!(
        atomos_error::said(&error),
        format!(
            "the entry offered does not hold at the ledger's head, and nothing is written: entry \
             0 does not hold: it is dated 2026-12-26, more than a day after 2026-12-24, today \
             here, signed by {}: the clock that dated it ran ahead of the clock here -- no writer \
             dates an entry past its tomorrow, and it is judged again on a later day",
            common::public(&first).fingerprint()
        )
    );
    assert_eq!(writer.state().position(), 0);
    let tomorrow = on(today.days_later(1), &writer);
    writer.append(&tomorrow).expect("dated tomorrow");
    assert_eq!(
        Replica::open(directory.path(), &kept(&writer), office.read())
            .expect("it opens")
            .entries()
            .len(),
        1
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
    let mut writer = Writer::open(
        directory.path(),
        signer_of(1),
        &held,
        office.read(),
        Day::today(),
    )
    .expect("opens again");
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
fn a_register_restored_from_a_backup_sets_aside_what_it_lacks_and_stops_nothing() {
    // Honest case (a) of the coordinator's ruling of 2026-12-29: the
    // register here put back to a copy from before its newest act.
    // Technique: state transition (the ledger opened against the register
    // as it stood before Ben's grant, written to, and opened again against
    // the register brought back); oracle: decision 0379 item 8 and option B
    // -- staleness is said, never a verdict: the entry that names a head
    // beyond the register held is set aside as a lag and named, the
    // entries before and after it are judged, the writer goes on, a ledger
    // received is taken with it set aside, and once the register is back
    // every entry holds -- the writer's own, which named the older head,
    // among them.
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
    let mut writer = Writer::open(
        directory.path(),
        signer_of(1),
        &first,
        office.read(),
        Day::today(),
    )
    .expect("opens again");
    recorded(&mut writer, &anna, "at the newest head");
    let held = kept(&writer);
    drop(writer);
    let lagging = Replica::open(directory.path(), &held, before.clone()).expect("it opens");
    let lag = Waiting::Lag {
        named: office.size(),
        held: before.checkpoint.size,
    };
    assert_eq!(lagging.aside().len(), 1);
    assert_eq!(
        (lagging.aside()[0].position, lagging.aside()[0].waiting),
        (1, lag)
    );
    assert_eq!(lagging.entries().len(), 1);
    assert_eq!(lagging.state().position(), 2);
    // The writer goes on against the register put back.
    let mut writer = Writer::open(
        directory.path(),
        signer_of(1),
        &held,
        before.clone(),
        Day::today(),
    )
    .expect("the writer goes on");
    recorded(&mut writer, &anna, "against the register put back");
    let held = kept(&writer);
    drop(writer);
    let lagging = Replica::open(directory.path(), &held, before.clone()).expect("it opens");
    assert_eq!((lagging.entries().len(), lagging.aside().len()), (2, 1));
    // The register brought back: every entry holds.
    let caught_up = Replica::open(directory.path(), &held, office.read()).expect("it opens");
    assert_eq!(caught_up.aside(), []);
    assert_eq!(caught_up.entries().len(), 3);
    assert_eq!(caught_up.state().named(), office.size());
    let shorter = Replica::open(other.path(), &first, before).expect("it opens");
    let state = shorter
        .received(&reader(directory.path()))
        .expect("taken with it set aside");
    assert_eq!((state.position(), state.aside().len()), (3, 1));
}

/// A ledger in `root` begun by Anna, then `flood` entries an unknown key
/// signed naming a register of `u64::MAX` acts appended by the log's engine
/// alone, as anyone holding the checkpoint key can, then one of Anna's:
/// its trust.
fn flooded(root: &Path, office: &Office, flood: usize) -> Trust {
    let (writer, anna) = begun(root, office);
    let state = writer.state().clone();
    drop(writer);
    let mut entry = entry_on(&state, TODAY, fields(Kind::IncidentRecord));
    entry.register = Seen {
        size: u64::MAX,
        root: office.head().root,
    };
    let stranger = signed(&entry, &[&common::key()]);
    let mut log = Log::open(
        Directory::open(&root.join("ledger")).expect("a store"),
        signer_of(1),
        ORIGIN,
    )
    .expect("the log");
    let entries: Vec<&[u8]> = std::iter::repeat_n(stranger.as_slice(), flood).collect();
    log.append(&entries, None)
        .expect("the engine takes any bytes");
    drop(log);
    let mut writer = Writer::open(
        root,
        signer_of(1),
        &trust(&state_note(root)),
        office.read(),
        Day::today(),
    )
    .expect("the writer goes on");
    recorded(&mut writer, &anna, "after the flood");
    kept(&writer)
}

/// The head of the log in `root`, as its signed note.
fn state_note(root: &Path) -> String {
    reader(root).note().to_owned()
}

#[test]
fn a_stranger_s_entry_naming_a_head_beyond_the_register_is_set_aside_and_stops_nothing() {
    // Breaker of F1 (the review of 05c12a81901): an entry by a key the
    // register here does not know, naming a register of u64::MAX acts,
    // stopped the judging of every entry after it and the writer for
    // good. Technique: error guessing (a log appended to by its engine
    // alone, past the writer); oracle: the coordinator's ruling of
    // 2026-12-29, option B -- set aside and named, nothing called forged,
    // the entries after it judged, the writer going on.
    let root = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    let held = flooded(root.path(), &office, 1);
    let replica = Replica::open(root.path(), &held, office.read()).expect("it opens");
    assert_eq!(replica.aside().len(), 1);
    assert_eq!(
        (replica.aside()[0].position, replica.aside()[0].waiting),
        (
            1,
            Waiting::Unknown {
                named: u64::MAX,
                held: office.size()
            }
        )
    );
    assert_eq!(
        replica
            .entries()
            .iter()
            .map(|accepted| accepted.position)
            .collect::<Vec<_>>(),
        [0, 2]
    );
}

#[test]
fn a_stranger_s_entry_dated_past_tomorrow_is_judged_by_its_day() {
    // The coordinator's ruling of 2026-12-30 on 0r: an entry by a key
    // unknown here is judged by its day before it is set aside -- one dated
    // further ahead than a clock's error allows is refused, never set aside
    // for every entry dated before it to wait on for good. Technique:
    // boundary values of the day (tomorrow here, the day after); oracle:
    // that ruling, and the writer's own bound, no entry past its tomorrow.
    let today = atomos_vault::administrator::Day::today();
    for (ahead, set_aside) in [(1, true), (2, false)] {
        let root = tempfile::tempdir().expect("a directory");
        let office = Office::founded("2026-12-20");
        let (writer, _) = begun(root.path(), &office);
        let mut entry = entry_on(writer.state(), TODAY, fields(Kind::IncidentRecord));
        drop(writer);
        entry.day = today.days_later(ahead);
        entry.register = Seen {
            size: u64::MAX,
            root: office.head().root,
        };
        let mut log = Log::open(
            Directory::open(&root.path().join("ledger")).expect("a store"),
            signer_of(1),
            ORIGIN,
        )
        .expect("the log");
        log.append(&[signed(&entry, &[&common::key()]).as_slice()], None)
            .expect("the engine takes any bytes");
        let held = trust(log.reader().note());
        drop(log);
        let opened = Replica::open(root.path(), &held, office.read());
        if set_aside {
            assert_eq!(opened.expect("it opens").aside().len(), 1, "{ahead}");
        } else {
            let error = opened.expect_err("refused for its day");
            assert!(
                matches!(&error, Error::Refused(refused)
                    if refused.position == 1 && matches!(refused.why, Dated { .. })),
                "{}",
                atomos_error::said(&error)
            );
        }
    }
}

#[test]
fn a_writer_refuses_a_removed_signer_s_entry_naming_a_head_beyond_its_register() {
    // Technique: state transition (Dora removed in the register the writer
    // holds, her entry naming a head beyond it); oracle: D-20261231-0250 --
    // a removal is final: the writer refuses the entry at once, for its
    // signer, and writes nothing, never setting it aside as signed by a key
    // unknown here.
    let root = tempfile::tempdir().expect("a directory");
    let mut office = Office::staffed("2026-12-20");
    let (anna, ben, dora) = (office.anna.clone(), office.ben.clone(), office.dora.clone());
    office.bare(
        atomos_register::act::Kind::Removal,
        &dora,
        &[&anna, &ben],
        "2026-12-21",
    );
    let held = office.read();
    let recovery = office.recovery.clone();
    office.grant(
        &common::key(),
        atomos_register::act::Person([9; 16]),
        common::holding(atomos_vault::administrator::rights::Right::Enrol),
        &[&recovery],
        "2026-12-22",
    );
    let mut writer = Writer::create(
        root.path(),
        ORIGIN,
        signer_of(1),
        held.clone(),
        Day::today(),
    )
    .expect("made");
    let mut entry = entry_on(writer.state(), TODAY, fields(Kind::IncidentOpen));
    entry.register = office.head();
    let error = writer
        .append(&signed(&entry, &[&dora]))
        .expect_err("refused at once");
    assert_eq!(
        atomos_error::said(&error),
        format!(
            "the entry offered does not hold at the ledger's head, and nothing is written: entry \
             0 does not hold: it is signed by {}, a key the register at {} acts had removed: \
             rights are the register's where an entry stands",
            common::public(&dora).fingerprint(),
            held.checkpoint.size
        )
    );
    assert_eq!(
        (writer.state().position(), writer.state().aside().len()),
        (0, 0)
    );
}

#[test]
fn the_writer_gives_the_last_day_the_ledger_holds_within_its_tomorrow() {
    // Technique: equivalence classes of the ledger's last day against the
    // writer's clock (none yet, today, tomorrow held, tomorrow set aside
    // alone); oracle: finding assurance-r17-3 as the brief rules it --
    // the later of today here and the ledger's latest day, never past
    // tomorrow here, said once in the writer for every caller.
    let root = tempfile::tempdir().expect("a directory");
    let mut office = Office::founded("2026-12-20");
    let before = office.read();
    let today = common::day(TODAY);
    let anna = office.anna.clone();
    let mut writer =
        Writer::create(root.path(), ORIGIN, signer_of(1), office.read(), today).expect("made");
    assert_eq!(writer.day(), today);
    let entry = entry_on(writer.state(), TODAY, fields(Kind::IncidentOpen));
    writer.append(&signed(&entry, &[&anna])).expect("today's");
    assert_eq!(writer.day(), today);
    let held = kept(&writer);
    drop(writer);
    // Ben, granted since, dates his entry tomorrow: held, it is the day the
    // writer gives.
    let tomorrow = today.days_later(1);
    let (ben, recovery) = (office.ben.clone(), office.recovery.clone());
    office.grant(
        &ben,
        common::BEN,
        atomos_vault::administrator::rights::Grants::full(),
        &[&recovery],
        "2026-12-21",
    );
    let mut writer =
        Writer::open(root.path(), signer_of(1), &held, office.read(), today).expect("opens");
    let entry = entry_on(
        writer.state(),
        &tomorrow.to_string(),
        fields(Kind::IncidentRecord),
    );
    writer
        .append(&signed(&entry, &[&ben]))
        .expect("Ben's, tomorrow");
    assert_eq!(writer.day(), tomorrow);
    let held = kept(&writer);
    drop(writer);
    // Set aside by a writer whose register lags, the only entry dated
    // tomorrow is his: the day it gives is still tomorrow, so that nothing
    // it signs waits for it.
    let lagging = Writer::open(root.path(), signer_of(1), &held, before, today).expect("opens");
    assert_eq!(lagging.state().aside().len(), 1);
    assert_eq!(lagging.day(), tomorrow);
}

#[test]
fn a_ledger_received_with_an_entry_dated_past_tomorrow_is_not_taken_and_the_replica_goes_on() {
    // Technique: state transition (Ben's computer, its clock 31 days ahead,
    // appends to a copy of the replica; the replica here is shown it, then
    // appended to by Anna); oracle: D-20261231-1241 -- refused at the
    // other readers until its day, and the other administrators' appends
    // never held behind it.
    let root = tempfile::tempdir().expect("a directory");
    let theirs = tempfile::tempdir().expect("a directory");
    let office = Office::staffed("2026-12-20");
    let (mut writer, anna) = begun(root.path(), &office);
    let held = kept(&writer);
    copied(root.path(), theirs.path());
    let ahead = Day::today().days_later(31);
    let mut bens =
        Writer::open(theirs.path(), signer_of(1), &held, office.read(), ahead).expect("opens");
    let entry = entry_on(
        bens.state(),
        &bens.day().to_string(),
        fields(Kind::IncidentRecord),
    );
    bens.append(&signed(&entry, &[&office.ben]))
        .expect("taken by his own clock");
    drop(bens);
    let replica = Replica::open(root.path(), &held, office.read()).expect("it opens");
    let error = replica
        .received(&reader(theirs.path()))
        .expect_err("refused for its day");
    assert!(
        matches!(&error, Error::Refused(refused)
            if refused.position == 1 && matches!(refused.why, Dated { day, .. } if day == ahead)),
        "{}",
        atomos_error::said(&error)
    );
    recorded(&mut writer, &anna, "Anna goes on");
    assert_eq!(writer.state().position(), 2);
}

#[test]
fn a_replica_read_without_its_trust_judges_every_entry_and_says_nothing_of_whose_it_is() {
    // Technique: equivalence classes (a ledger whole, another log's, none,
    // a tile lost); oracle: the coordinator's ruling of 2026-12-29 on
    // `atomos ledger list` -- what a reader without the vault's key can
    // check, it checks: the log, its entries, the register.
    let root = tempfile::tempdir().expect("a directory");
    let office = Office::founded("2026-12-20");
    flooded(root.path(), &office, 1);
    let replica = Replica::unheld(root.path(), ORIGIN, office.read()).expect("it reads");
    assert_eq!(replica.aside().len(), 1);
    assert_eq!(replica.entries().len(), 2);
    assert_eq!(replica.checkpoint().root, replica.state().root());
    let error = Replica::unheld(root.path(), &origin("another"), office.read())
        .expect_err("another project's");
    assert!(
        matches!(error, Error::Log(_)),
        "{}",
        atomos_error::said(&error)
    );
    let error = Replica::unheld(&root.path().join("nowhere"), ORIGIN, office.read())
        .expect_err("no replica");
    assert!(
        matches!(error, Error::Absent { .. }),
        "{}",
        atomos_error::said(&error)
    );
    fs::remove_file(root.path().join("ledger/tile/0/000.p/3")).expect("a tile lost");
    let error = Replica::unheld(root.path(), ORIGIN, office.read()).expect_err("a tile lost");
    assert!(
        matches!(error, Error::Log(atomos_ledger::log::Error::Absent { .. })),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_thousand_entries_set_aside_are_seen_and_judging_and_writing_still_work() {
    // The coordinator's ruling of 2026-12-29, option B: a flood of entries
    // set aside is seen, and the replica is still judged and its writer
    // still opens over it. Technique: a flood of a thousand; oracle: every
    // entry set aside counted, the entries before it judged as they were.
    // What a flood costs is the measurement below.
    let office = Office::founded("2026-12-20");
    let root = tempfile::tempdir().expect("a directory");
    let held = flooded(root.path(), &office, 1000);
    let replica = Replica::open(root.path(), &held, office.read()).expect("it opens");
    assert_eq!(replica.aside().len(), 1000);
    assert_eq!(replica.entries().len(), 2);
    let writer = Writer::open(
        root.path(),
        signer_of(1),
        &held,
        office.read(),
        Day::today(),
    )
    .expect("the writer opens");
    assert_eq!(writer.state().aside().len(), 1000);
}

#[test]
#[ignore = "a measurement: run it with --ignored when the judging of entries set aside changes"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_thousand_entries_set_aside_are_timed_beside_a_hundred() {
    // What judging and writing cost over a flood set aside: a thousand
    // against a hundred, each opened three times and the fastest taken.
    // Linear work makes the thousand about ten times the hundred, quadratic
    // about a hundred; the figures are said, and judged by whoever reads
    // them, as no verdict here waits on the clock (section 5d rule 45).
    use std::time::{Duration, Instant};

    let office = Office::founded("2026-12-20");
    let opened = |flood: usize| {
        let root = tempfile::tempdir().expect("a directory");
        let held = flooded(root.path(), &office, flood);
        let (mut judging, mut writing) = (Duration::MAX, Duration::MAX);
        for _ in 0..3 {
            let started = Instant::now();
            let replica = Replica::open(root.path(), &held, office.read()).expect("it opens");
            judging = judging.min(started.elapsed());
            assert_eq!(replica.aside().len(), flood);
            let started = Instant::now();
            let writer = Writer::open(
                root.path(),
                signer_of(1),
                &held,
                office.read(),
                Day::today(),
            )
            .expect("the writer opens");
            writing = writing.min(started.elapsed());
            assert_eq!(writer.state().aside().len(), flood);
        }
        (judging, writing)
    };
    let hundred = opened(100);
    let thousand = opened(1000);
    eprintln!(
        "set aside, judging and writing: a hundred {hundred:?}, a thousand {thousand:?}, \
         {:.1} and {:.1} times",
        thousand.0.as_secs_f64() / hundred.0.as_secs_f64(),
        thousand.1.as_secs_f64() / hundred.1.as_secs_f64()
    );
}

#[test]
fn an_entry_that_depends_on_one_set_aside_waits_with_it() {
    // Technique: state transition (Ben's version set aside where the
    // register here does not know him, then Anna's publication of it judged
    // against the register here); oracle: option B -- what depends on an
    // entry set aside waits with it, never refused for a version it cannot
    // see, and once the register is back both hold.
    let root = tempfile::tempdir().expect("a directory");
    let mut office = Office::founded("2026-12-20");
    let before = office.read();
    let (writer, anna) = begun(root.path(), &office);
    let first = kept(&writer);
    drop(writer);
    let (ben, recovery) = (office.ben.clone(), office.recovery.clone());
    office.grant(
        &ben,
        common::BEN,
        atomos_vault::administrator::rights::Grants::full(),
        &[&recovery],
        "2026-12-21",
    );
    let mut writer = Writer::open(
        root.path(),
        signer_of(1),
        &first,
        office.read(),
        Day::today(),
    )
    .expect("opens again");
    let proposed = entry_on(writer.state(), TODAY, common::version(None, "a version"));
    let version = writer
        .append(&signed(&proposed, &[&ben]))
        .expect("Ben's version")
        .digest;
    // Anna's publication of it, judged against the register put back.
    let publication = Entry {
        day: common::day(TODAY),
        after: writer.state().seen(),
        register: office.head_at(before.checkpoint.size),
        body: Body::Publish {
            version,
            plan: common::named("a plan"),
        },
    };
    drop(writer);
    let mut log = Log::open(
        Directory::open(&root.path().join("ledger")).expect("a store"),
        signer_of(1),
        ORIGIN,
    )
    .expect("the log");
    log.append(&[signed(&publication, &[&anna]).as_slice()], None)
        .expect("appended");
    let held = trust(log.reader().note());
    drop(log);
    let lagging = Replica::open(root.path(), &held, before).expect("it opens");
    let waiting: Vec<_> = lagging
        .aside()
        .iter()
        .map(|aside| (aside.position, aside.waiting))
        .collect();
    assert_eq!(
        waiting,
        [
            (
                1,
                Waiting::Unknown {
                    named: office.size(),
                    held: office.size() - 1
                }
            ),
            (2, Waiting::On { entry: 1 })
        ]
    );
    assert_eq!(lagging.entries().len(), 1);
    let caught_up = Replica::open(root.path(), &held, office.read()).expect("it opens");
    assert_eq!((caught_up.entries().len(), caught_up.aside().len()), (3, 0));
    assert_eq!(caught_up.state().published(), Some(&version));
}

#[test]
fn what_one_set_aside_would_refuse_once_it_holds_waits_for_it() {
    // Breaker of finding 1 of the second review of 0r: a writer whose
    // register lagged appended past an entry set aside what that entry,
    // once the register caught up, refused -- a publication onto the one
    // published before it, an entry dated before it, a copy of it -- and
    // the ledger stopped for every reader. Technique: state transition (Ben
    // admitted since the register the writer holds publishes, dated
    // tomorrow; the writer goes on); oracle: option B as it must hold over
    // time -- no entry held now is refused once the register catches up:
    // what would be waits, the writer appends none of it and the rest.
    let root = tempfile::tempdir().expect("a directory");
    let mut office = Office::founded("2026-12-20");
    let before = office.read();
    let (mut writer, anna) = begun(root.path(), &office);
    let mut proposed = |what: &str| {
        let entry = entry_on(writer.state(), TODAY, common::version(None, what));
        writer
            .append(&signed(&entry, &[&anna]))
            .expect("Anna's version")
            .digest
    };
    let (first, second) = (proposed("the first"), proposed("the second"));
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
    let tomorrow = "2026-12-25";
    let publish = |state: &State, version| {
        let plan = common::named("a plan");
        entry_on(state, tomorrow, Body::Publish { version, plan })
    };
    let mut writer = Writer::open(
        root.path(),
        signer_of(1),
        &held,
        office.read(),
        Day::today(),
    )
    .expect("opens again");
    let bens = signed(&publish(writer.state(), first), &[&ben]);
    writer.append(&bens).expect("Ben's publication");
    let held = kept(&writer);
    drop(writer);
    let mut lagging = Writer::open(root.path(), signer_of(1), &held, before, Day::today())
        .expect("the writer goes on");
    assert_eq!(lagging.state().aside().len(), 1);
    let at = |state: &State, day| entry_on(state, day, fields(Kind::IncidentRecord));
    for (bytes, what) in [
        (
            signed(&publish(lagging.state(), second), &[&anna]),
            "a publication after",
        ),
        (
            signed(&at(lagging.state(), TODAY), &[&anna]),
            "an entry dated before",
        ),
        (bens, "a copy"),
    ] {
        // The refusal names what it waits on, as a person at the command
        // line reads it: who signed it, its day, and what settles it.
        let error = lagging.append(&bytes).expect_err(what);
        assert!(
            matches!(&error, Error::Unappended(refused)
                if matches!(refused.why, Waits { on: 3, by: Some(_) })),
            "{what}: {}",
            atomos_error::said(&error)
        );
        assert!(
            atomos_error::said(&error).contains(&format!(
                "it depends on entry 3, signed by {} on {tomorrow} and set aside until the \
                 register here holds its head at {} acts",
                common::public(&ben).fingerprint(),
                office.size()
            )),
            "{what}: {}",
            atomos_error::said(&error)
        );
    }
    let entry = at(lagging.state(), tomorrow);
    lagging
        .append(&signed(&entry, &[&anna]))
        .expect("the rest appended");
    let held = kept(&lagging);
    drop(lagging);
    let caught_up = Replica::open(root.path(), &held, office.read()).expect("it opens");
    assert_eq!((caught_up.entries().len(), caught_up.aside().len()), (5, 0));
    assert_eq!(caught_up.state().published(), Some(&first));
}

#[test]
fn a_clock_behind_or_ahead_voids_nothing_and_stops_nothing() {
    // Honest case (b) of the coordinator's ruling of 2026-12-29. Technique:
    // boundary values of the clocks (the register's writer a half-year
    // ahead, the ledger's writer days behind the register's acts, and a
    // day behind its own last entry); oracle: decision 0349 as amended --
    // an act logged later never reaches back to void an entry, and an
    // entry the writer dates before the one before it is refused at the
    // append alone, nothing written, the writer going on.
    let root = tempfile::tempdir().expect("a directory");
    let mut office = Office::founded("2026-12-20");
    let (ben, recovery) = (office.ben.clone(), office.recovery.clone());
    // Ben's grant logged by a clock half a year ahead.
    office.grant(
        &ben,
        common::BEN,
        atomos_vault::administrator::rights::Grants::full(),
        &[&recovery],
        "2027-06-24",
    );
    let mut writer = Writer::create(
        root.path(),
        ORIGIN,
        signer_of(1),
        office.read(),
        Day::today(),
    )
    .expect("made");
    // Ben's entry dated by a clock behind the act that granted him.
    let behind = entry_on(writer.state(), "2026-12-19", fields(Kind::IncidentOpen));
    writer
        .append(&signed(&behind, &[&ben]))
        .expect("an entry dated behind the register's clock");
    let earlier = entry_on(writer.state(), "2026-12-18", fields(Kind::IncidentRecord));
    let error = writer
        .append(&signed(&earlier, &[&ben]))
        .expect_err("dated before the entry before it");
    assert!(
        matches!(&error, Error::Unappended(refused) if refused.position == 1),
        "{}",
        atomos_error::said(&error)
    );
    recorded(&mut writer, &ben, "dated right again");
    let replica = Replica::open(root.path(), &kept(&writer), office.read()).expect("it opens");
    assert_eq!((replica.entries().len(), replica.aside().len()), (2, 0));
}

#[test]
fn a_brake_raised_and_lowered_again_bounds_no_entry() {
    // Honest case (c) of the coordinator's ruling of 2026-12-29: the
    // register grew past the brake's present limits under a setting since
    // lowered. Technique: state transition (twelve grants in a day under
    // raised limits, then one more under the defaults again); oracle:
    // option B -- no bound on the size an entry may name is drawn from the
    // brake, so every entry judged against any of those heads holds.
    let root = tempfile::tempdir().expect("a directory");
    let mut office = Office::staffed("2026-12-20");
    let (anna, ben) = (office.anna.clone(), office.ben.clone());
    let raised = atomos_brake::limits::Limit { hour: 50, day: 50 };
    office.limits = atomos_brake::limits::Limits::default()
        .with(
            atomos_brake::class::Class::AdministratorGrants,
            atomos_brake::limits::Scope::Actor,
            raised,
        )
        .with(
            atomos_brake::class::Class::AdministratorGrants,
            atomos_brake::limits::Scope::Project,
            raised,
        );
    let mut granted = Vec::new();
    for person in 10..22_u8 {
        let key = common::key();
        office.grant(
            &key,
            atomos_register::act::Person([person; 16]),
            atomos_vault::administrator::rights::Grants::full(),
            &[&anna, &ben],
            "2026-12-21",
        );
        granted.push(key);
    }
    office.limits = atomos_brake::limits::Limits::default();
    let last = common::key();
    office.grant(
        &last,
        atomos_register::act::Person([30; 16]),
        atomos_vault::administrator::rights::Grants::full(),
        &[&anna, &ben],
        "2026-12-22",
    );
    let mut writer = Writer::create(
        root.path(),
        ORIGIN,
        signer_of(1),
        office.read(),
        Day::today(),
    )
    .expect("made");
    for key in granted.iter().chain([&last]) {
        recorded(&mut writer, key, "a grantee records");
    }
    let replica = Replica::open(root.path(), &kept(&writer), office.read()).expect("it opens");
    assert_eq!((replica.entries().len(), replica.aside().len()), (13, 0));
    assert_eq!(replica.state().named(), office.size());
}
