// SPDX-License-Identifier: Apache-2.0

//! The tests of the backup section's schema: what it reads, what it
//! refuses, and the plans it derives.

use atomos_replication::copies::{self, Refusal};
use atomos_replication::generation;
use atomos_replication::interval;

use super::{
    Dataset, Guid, LONGEST_PROPERTY, List, Listed, Mislisted, Moment, Order, Request, Scope,
    Sender, Signature, Unasked, Unlisted, Unrequested, Unscoped, Volume, host_entry,
    order_checked_target, order_restart_unit, pull_entry, receive_account, restore_entry,
    signer_entry, unresumed, volume_place,
};

/// A signature as the snapshots' program keeps it: `ssh-keygen -Y sign`
/// over a snapshot's line, by a key made for this alone, its armour taken
/// away.
pub(super) const SIGNED: &str = "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg+i76qsecC5O9EeN/H4w9YyOJDjCcCorrqNHKQcEn8pMAAAANYXRvbW9zLWJhY2t1cAAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEDgS6akbGrCEp/axc8g9VhWxoHC3NzQdWod23jdNve44Bi9vEpBlPmlUkOHNUKV/lTacNE8fADWXpK9Y/shnPcD";

/// The remainder of a raw incremental send of the volume `forgejo` on
/// the home, cut short, as a copy at another site asks it.
const CUT_SEND: &str = "data/atomos-volumes/forgejo@atomos-20261222T183500Z 42 41 129 1048576";

/// What the endpoint says of `resume` with other than five words.
const RESUME_ARITY: &str =
    "resume takes a snapshot, its GUID, the GUID it goes on from or -, an object and an offset";

/// What a refusal says, whole.
pub(super) fn said(refusal: &impl std::error::Error) -> String {
    atomos_error::said(refusal)
}

#[test]
fn the_backup_s_keys_are_atomos_s_own_entries_named_for_their_machine() {
    assert_eq!(host_entry("files"), "backup_host_files");
    assert_eq!(pull_entry("keeper"), "backup_pull_keeper");
    assert_eq!(restore_entry("files"), "backup_restore_files");
    assert_eq!(signer_entry("files"), "backup_signer_files");
    assert_eq!(receive_account(2), "atomos-receive-2");
}

/// Verifies: M10.57. Technique: example. Oracle: systemd.unit(5) -- a
/// target's name ends `.target`, a service's `.service`.
///
/// The restore order's restart and the target the check's word reaches,
/// which wants it, named for their pool.
#[test]
fn the_order_s_restart_is_wanted_by_a_target_named_for_its_pool() {
    assert_eq!(
        order_checked_target("data"),
        "atomos-restore-order-checked-data.target"
    );
    assert_eq!(
        order_restart_unit("data"),
        "atomos-restore-order-restart-data.service"
    );
}

/// Verifies: REQ-BACKUP-1, REQ-BACKUP-6. Technique: partition, boundary.
/// Oracle: specification -- a dataset right below its pool's root
/// (docs/modules/backup.md), each part by the one grammar of names, a
/// pool's 32 characters at most (Q-370) and a dataset's 63.
#[test]
fn a_dataset_is_a_pool_s_name_and_a_name_right_below_its_root() {
    let longest_pool = format!("p{}", "0".repeat(31));
    let longest_name = format!("d{}", "0".repeat(62));
    for (text, pool, name) in [
        ("data/files", "data", "files"),
        ("tank/atomos-journal", "tank", "atomos-journal"),
        (
            &format!("{}/{}", &longest_pool[..31], &longest_name[..62]),
            &longest_pool[..31],
            &longest_name[..62],
        ),
        (
            &format!("{longest_pool}/{longest_name}"),
            &longest_pool[..],
            &longest_name[..],
        ),
    ] {
        let dataset: Dataset = text.parse().expect(text);
        assert_eq!((dataset.pool(), dataset.name()), (pool, name));
        assert_eq!(dataset.to_string(), text);
    }
    for not in [
        "data",
        "data/",
        "/files",
        "data/files/more",
        "Data/files",
        "data/Files",
        "1data/files",
        "data-/files",
        "data/files-",
        &format!("{longest_pool}0/files"),
        &format!("data/{longest_name}0"),
    ] {
        let refused = not.parse::<Dataset>().expect_err(not);
        assert_eq!(
            said(&refused),
            "expected a dataset, <pool>/<dataset>, each a name"
        );
    }
}

/// Verifies: REQ-BACKUP-1, REQ-BACKUP-6. Technique: boundary,
/// partition. Oracle: specification -- the unsigned 64-bit integers from
/// 1, as `zfs get -p guid` prints them: decimal, without a leading zero
/// or a sign.
#[test]
fn a_guid_is_a_whole_number_of_64_bits_written_one_way() {
    for (text, number) in [
        ("1", 1),
        ("2", 2),
        ("18446744073709551614", u64::MAX - 1),
        ("18446744073709551615", u64::MAX),
    ] {
        let guid: Guid = text.parse().expect(text);
        assert_eq!(guid.number(), number);
        assert_eq!(guid.to_string(), text);
    }
    for not in [
        "",
        "0",
        "01",
        "+1",
        "-1",
        "1a",
        " 1",
        "18446744073709551616",
    ] {
        let refused = not.parse::<Guid>().expect_err(not);
        assert!(said(&refused).starts_with("expected a GUID"), "{not:?}");
    }
}

/// Verifies: REQ-BACKUP-6. Technique: boundary, partition. Oracle:
/// specification -- RFC 4648 section 4's base64, padded, in one writing,
/// shorter than OpenZFS's `ZAP_MAXVALUELEN` (8192) of a user property.
#[test]
fn a_signature_is_base64_written_one_way_that_a_user_property_holds() {
    let longest = "A".repeat(LONGEST_PROPERTY - LONGEST_PROPERTY % 4);
    for text in [SIGNED, "QQ==", &longest, &longest[4..]] {
        let signature: Signature = text.parse().expect(text);
        assert_eq!(signature.to_string(), text);
    }
    for not in [
        "",
        "QQ",
        "QR==",
        "QQ==QQ==",
        "Q-_A",
        "QUJD\nREVG",
        &"A".repeat(LONGEST_PROPERTY + 1),
    ] {
        let refused = not.parse::<Signature>().expect_err(not);
        assert_eq!(
            said(&refused),
            "expected a signature, standard base64 of fewer than 8192 bytes"
        );
    }
}

/// Verifies: REQ-BACKUP-1, REQ-BACKUP-7. Technique: partition, syntax.
/// Oracle: specification -- each production of the request
/// (docs/modules/backup.md), its line written again as itself.
#[test]
fn each_request_the_endpoint_answers_reads_as_it_is_written() {
    let dataset: Dataset = "data/files".parse().expect("a dataset");
    let moment: Moment = "20261215T020000Z".parse().expect("a moment");
    for (line, request) in [
        ("list", Request::List),
        (
            "send data/files atomos-20261215T020000Z",
            Request::Send {
                dataset: dataset.clone(),
                moment: moment.clone(),
                from: None,
            },
        ),
        (
            "send data/files atomos-20261215T020000Z 9216473215066402315",
            Request::Send {
                dataset,
                moment,
                from: Some("9216473215066402315".parse().expect("a GUID")),
            },
        ),
    ] {
        assert_eq!(Request::read(line), Ok(request.clone()), "{line}");
        assert_eq!(request.line(), line);
    }
}

/// Verifies: REQ-BACKUP-1. Technique: partition, syntax. Oracle:
/// specification -- the request's grammar, the first of several faults
/// said, in the words `send-a-backup` refuses with (atomos-modules,
/// `backup/programs/mod.rs`), a client's word printable. The grammar is
/// stricter than that program's `set -- $request`: one space between
/// words, none before or after, so that a request has one writing, and a
/// line of other spaces is refused for its spaces.
#[test]
fn every_other_request_is_refused_in_the_endpoint_s_words() {
    for (line, refusal, words) in [
        (
            "",
            Unrequested::Unanswered(String::new()),
            "nothing is no request it answers",
        ),
        (
            "destroy data/files",
            Unrequested::Unanswered("destroy".to_owned()),
            "destroy is no request it answers",
        ),
        (
            " list",
            Unrequested::Spaced,
            "its words are not one space apart, with none before or after",
        ),
        (
            "list ",
            Unrequested::Spaced,
            "its words are not one space apart, with none before or after",
        ),
        (
            "send  data/files atomos-20261215T020000Z",
            Unrequested::Spaced,
            "its words are not one space apart, with none before or after",
        ),
        (
            "list data/files",
            Unrequested::ListArity,
            "list takes nothing",
        ),
        (
            "send data/files",
            Unrequested::SendArity,
            "send takes a dataset, a snapshot and a GUID",
        ),
        (
            "send data/files atomos-20261215T020000Z 1 2",
            Unrequested::SendArity,
            "send takes a dataset, a snapshot and a GUID",
        ),
        (
            "send data/ atomos-x 0",
            Unrequested::NoDataset("data/".to_owned()),
            "data/ is no dataset of the scope",
        ),
        (
            "send data/files 20261215T020000Z 0",
            Unrequested::NoSnapshot("20261215T020000Z".to_owned()),
            "20261215T020000Z is no snapshot of the backup's",
        ),
        (
            "send data/files atomos-20261215T020000Z 0",
            Unrequested::NoGuid("0".to_owned()),
            "0 is no GUID",
        ),
        (
            "send data/files atomos-20261215T020000Z ",
            Unrequested::Spaced,
            "its words are not one space apart, with none before or after",
        ),
        (
            "destroy\n<3>forged",
            Unrequested::Unanswered("destroy\n<3>forged".to_owned()),
            "destroy\\n<3>forged is no request it answers",
        ),
        (
            "send data/files\u{1b}[2J atomos-x",
            Unrequested::NoDataset("data/files\u{1b}[2J".to_owned()),
            "data/files\\u{1b}[2J is no dataset of the scope",
        ),
        (
            "send data/files atomos-\u{e9} 1",
            Unrequested::NoSnapshot("atomos-\u{e9}".to_owned()),
            "atomos-\\u{e9} is no snapshot of the backup's",
        ),
        (
            "send data/files atomos-20261215T020000Z 1\t",
            Unrequested::NoGuid("1\t".to_owned()),
            "1\\t is no GUID",
        ),
    ] {
        let refused = Request::read(line).expect_err(line);
        assert_eq!(refused, refusal, "{line:?}");
        assert_eq!(said(&refused), words, "{line:?}");
    }
}

/// Verifies: REQ-BACKUP-188. Technique: partition, syntax. Oracle:
/// specification -- a copy's requests (docs/modules/backup.md): a
/// volume's name by the one grammar of names, `resume` with the five
/// fields of a remainder, each in its form, the first fault said in the
/// endpoint's words -- a client's word by the endpoint's one
/// `printable`, as a `send`'s is.
#[test]
fn every_other_copy_s_request_is_refused_in_the_endpoint_s_words() {
    for (line, refusal, words) in [
        (
            "send Data atomos-x 0",
            Unrequested::NoVolume("Data".to_owned()),
            "Data is no volume of the scope",
        ),
        (
            "send data atomos-x 0",
            Unrequested::NoSnapshot("atomos-x".to_owned()),
            "atomos-x is no snapshot of the backup's",
        ),
        ("resume", Unrequested::ResumeArity, RESUME_ARITY),
        (
            "resume 1-e604ea4bf-e0-789c63",
            Unrequested::ResumeArity,
            RESUME_ARITY,
        ),
        (
            "resume forgejo@atomos-x 7 - 0 0 0",
            Unrequested::ResumeArity,
            RESUME_ARITY,
        ),
        (
            "resume forgejo 7 - 0 0",
            Unrequested::NoSnapshotName("forgejo".to_owned()),
            "forgejo is no snapshot's name of one word",
        ),
        (
            "resume data/forgejo@a 0 - 0 0",
            Unrequested::NoGuid("0".to_owned()),
            "0 is no GUID",
        ),
        (
            "resume data/forgejo@a 7 x 0 0",
            Unrequested::NoStart("x".to_owned()),
            "x is neither a GUID nor -",
        ),
        (
            "resume data/forgejo@a 7 - 01 0",
            Unrequested::NoObject("01".to_owned()),
            "01 is no object's number",
        ),
        (
            "resume data/forgejo@a 7 - 0 a\"b",
            Unrequested::NoOffset("a\"b".to_owned()),
            "a\"b is no offset",
        ),
        (
            "resume data/forgejo@a 7 - 0 \u{1b}[2J",
            Unrequested::NoOffset("\u{1b}[2J".to_owned()),
            "\\u{1b}[2J is no offset",
        ),
        (
            "resume data/forgejo@a 7 - 0 \u{e9}",
            Unrequested::NoOffset("\u{e9}".to_owned()),
            "\\u{e9} is no offset",
        ),
    ] {
        let refused = Request::read(line).expect_err(line);
        assert_eq!(refused, refusal, "{line:?}");
        assert_eq!(said(&refused), words, "{line:?}");
    }
    // Five words that are no remainder's shape, which no line one
    // space apart reaches, are said as `resume`'s arity all the same.
    assert_eq!(unresumed(Unasked::Shape), Unrequested::ResumeArity);
}

/// Verifies: REQ-BACKUP-6, REQ-BACKUP-7, REQ-BACKUP-19. Technique:
/// partition, syntax. Oracle: specification -- each production of a
/// list's line (docs/modules/backup.md), a snapshot signed and unsigned
/// and a bookmark, its line written again as itself; a deposit's are
/// [`super::deposits`]'s.
#[test]
fn each_kind_of_line_a_list_has_reads_as_it_is_written() {
    let dataset: Dataset = "data/files".parse().expect("a dataset");
    let moment: Moment = "20261215T020000Z".parse().expect("a moment");
    let guid: Guid = "9216473215066402315".parse().expect("a GUID");
    for (line, listed) in [
        (
            format!("data/files@atomos-20261215T020000Z 9216473215066402315 {SIGNED}"),
            Listed::Snapshot {
                dataset: dataset.clone(),
                moment: moment.clone(),
                guid,
                signature: Some(SIGNED.parse().expect("a signature")),
            },
        ),
        (
            "data/files@atomos-20261215T020000Z 9216473215066402315 -".to_owned(),
            Listed::Snapshot {
                dataset: dataset.clone(),
                moment: moment.clone(),
                guid,
                signature: None,
            },
        ),
        (
            "data/files#atomos-20261215T020000Z 9216473215066402315".to_owned(),
            Listed::Bookmark {
                dataset,
                moment,
                guid,
            },
        ),
    ] {
        assert_eq!(Listed::read(&line), Ok(listed.clone()), "{line}");
        assert_eq!(listed.line(), line);
    }
}

/// Verifies: REQ-BACKUP-6. Technique: partition, syntax. Oracle:
/// specification -- the grammar of a list's line (docs/modules/backup.md),
/// each field mutated in turn and the shapes' separators swapped, the
/// first fault in the fields' order said.
#[test]
fn a_line_that_is_none_of_the_list_s_is_refused_for_its_first_fault() {
    for (line, refusal) in [
        ("", Unlisted::Unshaped),
        ("data/files@atomos-20261215T020000Z", Unlisted::Unshaped),
        (
            "data/files@atomos-20261215T020000Z 1 - x",
            Unlisted::NoVolume("data/files".to_owned()),
        ),
        ("data/files@atomos-20261215T020000Z 1", Unlisted::Unshaped),
        ("data/files#atomos-20261215T020000Z 1 -", Unlisted::Unshaped),
        ("data/files@atomos-20261215T020000Z  -", Unlisted::Spaced),
        (" data/files#atomos-20261215T020000Z 1", Unlisted::Spaced),
        ("data/files#atomos-20261215T020000Z 1 ", Unlisted::Spaced),
        (
            "data/@atomos-20261215T020000Z 0 x",
            Unlisted::NoDataset("data/".to_owned()),
        ),
        (
            "Data@atomos-20261215T020000Z 0 x",
            Unlisted::NoVolume("Data".to_owned()),
        ),
        (
            "data/files@20261215T020000Z 0 x",
            Unlisted::NoSnapshot("20261215T020000Z".to_owned()),
        ),
        (
            "data/files#atomos-20261215T020000Z#x 1",
            Unlisted::NoSnapshot("atomos-20261215T020000Z#x".to_owned()),
        ),
        (
            "data/files@atomos-20261215T020000Z 01 x",
            Unlisted::NoGuid("01".to_owned()),
        ),
        (
            "data/files@atomos-20261215T020000Z 1 x",
            Unlisted::NoSignature,
        ),
    ] {
        assert_eq!(Listed::read(line), Err(refusal), "{line:?}");
    }
    for (refusal, words) in [
        (
            Unlisted::NoDataset("data\n".to_owned()),
            "\"data\\n\" is not a dataset as the machine names it, <pool>/<dataset>",
        ),
        (
            Unlisted::NoSnapshot("now".to_owned()),
            "\"now\" is not a name of the backup's, atomos-YYYYMMDDTHHMMSSZ",
        ),
        (
            Unlisted::NoGuid("01".to_owned()),
            "\"01\" is not a GUID, a whole number from 1 without a leading zero",
        ),
        (
            Unlisted::Spaced,
            "its words are not one space apart, with none before or after",
        ),
        (
            Unlisted::NoSignature,
            "its signature is neither `-` nor standard base64 of fewer than 8192 bytes",
        ),
    ] {
        assert_eq!(said(&refusal), words);
    }
}

/// Verifies: REQ-BACKUP-6, REQ-BACKUP-7. Technique: partition,
/// combinatorial. Oracle: specification -- the answer empty, whole, cut
/// short or with a blank line, crossed with its sender: a bookmark from a
/// machine alone (docs/modules/backup.md), a list written again as
/// itself; a deposit's lines in a list are [`super::deposits`]'s.
#[test]
fn a_list_is_read_whole_as_its_sender_may_answer_it() {
    let snapshot = "data/files@atomos-20261215T020000Z 9216473215066402315 -\n";
    let bookmark = "data/files#atomos-20261215T020000Z 9216473215066402315\n";
    let machine = format!("{snapshot}{bookmark}");
    for (text, sender, entries) in [
        ("", Sender::Machine, 0),
        ("", Sender::Hub, 0),
        (snapshot, Sender::Hub, 1),
        (&machine[..], Sender::Machine, 2),
    ] {
        let list = List::read(text, &sender).expect(text);
        assert_eq!(list.entries.len(), entries);
        assert_eq!(list.text(), text);
    }
    assert_eq!(
        List::read(&machine, &Sender::Hub),
        Err(Mislisted::Bookmark { number: 2 })
    );
    let cut = machine.trim_end_matches('\n');
    assert_eq!(List::read(cut, &Sender::Machine), Err(Mislisted::Unended));
    let blank = format!("{snapshot}\n");
    let refused = List::read(&blank, &Sender::Machine).expect_err("a blank line");
    assert_eq!(
        refused,
        Mislisted::Line {
            number: 2,
            why: Unlisted::Unshaped
        }
    );
    assert!(
        said(&refused).starts_with("its line 2 is no line of a backup's list: not `"),
        "{}",
        said(&refused)
    );
    assert_eq!(
        said(&Mislisted::Unended),
        "its last line has no end, as an answer cut short has none"
    );
    assert_eq!(
        said(&Mislisted::Bookmark { number: 2 }),
        "its line 2 is a bookmark, which only a machine lists"
    );
}

/// Verifies: REQ-BACKUP-8. Technique: partition, boundary. Oracle:
/// specification -- the order's grammar as `Order`'s documentation
/// states it, its pool and moments by the backup's rules of a pool's name
/// and a moment.
#[test]
fn a_restore_order_reads_back_as_it_was_written_and_nothing_else_reads() {
    for line in [
        "restore data 20261215T103000Z newest",
        "restore data 20261215T103000Z 20261214T020000Z",
        "confirm data 20261215T103000Z",
    ] {
        let order = Order::read(line).expect(line);
        assert_eq!(order.line(), line);
        assert_eq!(order.pool(), "data");
    }
    let order = Order::read("restore data 20261215T103000Z newest").expect("an order");
    assert_eq!(order.carried(), "restore 20261215T103000Z newest");
    let order = Order::read("confirm tank 20261215T103000Z").expect("an order");
    assert_eq!(order.carried(), "confirm 20261215T103000Z");
    for (line, why) in [
        ("restore data 20261215T103000Z", "not `restore"),
        ("restore Data 20261215T103000Z newest", "not a pool's name"),
        ("restore 1data 20261215T103000Z newest", "not a pool's name"),
        ("restore data- 20261215T103000Z newest", "not a pool's name"),
        (
            "restore p00000000000000000000000000000000 20261215T103000Z newest",
            "not a pool's name",
        ),
        ("restore data yesterday newest", "is not a moment"),
        ("restore data 20261215T103000Z 2026", "is not a moment"),
        (
            "restore data 20261215T103000Z 20260230T000000Z",
            "is not a moment",
        ),
        ("confirm  20261215T103000Z", "not a pool's name"),
        ("confirm data now", "is not a moment"),
        ("forget data 20261215T103000Z", "not `restore"),
    ] {
        let told = atomos_error::said(&Order::read(line).expect_err(line));
        assert!(told.contains(why), "{line}: {told}");
    }
}

// --- a replicated volume's copies (decision 0127) -------------------

/// Verifies: REQ-BACKUP-182, REQ-BACKUP-7. Technique: partition,
/// syntax. Oracle: specification -- the scope's grammar
/// (docs/modules/backup.md): `own`, `returned <machine>`, `copy
/// <volume>`, `copy <volume> other-site` and `hub <volume>`, each read
/// and written again as itself, everything else refused for its first
/// fault.
#[test]
fn a_scope_reads_as_its_key_forces_it_and_nothing_else_reads() {
    let forgejo: Volume = "forgejo".parse().expect("a volume");
    for (line, scope) in [
        ("own", Scope::Own),
        (
            "returned files",
            Scope::Returned("files".parse().expect("a machine")),
        ),
        (
            "copy forgejo",
            Scope::Copy {
                volume: forgejo.clone(),
                path: interval::Scope::Site,
            },
        ),
        (
            "copy forgejo other-site",
            Scope::Copy {
                volume: forgejo.clone(),
                path: interval::Scope::OtherSite,
            },
        ),
        ("hub forgejo", Scope::Hub(forgejo.clone())),
    ] {
        assert_eq!(Scope::read(line), Ok(scope.clone()), "{line}");
        assert_eq!(scope.line(), line);
    }
    for (line, refusal, words) in [
        (
            "",
            Unscoped::Unknown(String::new()),
            "nothing is no scope it has",
        ),
        (
            "own ",
            Unscoped::Spaced,
            "its words are not one space apart, with none before or after",
        ),
        (
            "copy",
            Unscoped::Unknown("copy".to_owned()),
            "copy is no scope it has",
        ),
        (
            "own files",
            Unscoped::Unknown("own files".to_owned()),
            "own files is no scope it has",
        ),
        (
            "copy forgejo elsewhere",
            Unscoped::Unknown("copy forgejo elsewhere".to_owned()),
            "copy forgejo elsewhere is no scope it has",
        ),
        (
            "returned ../x",
            Unscoped::NoMachine("../x".to_owned()),
            "../x is no machine",
        ),
        (
            "copy data/forgejo",
            Unscoped::NoVolume("data/forgejo".to_owned()),
            "data/forgejo is no volume",
        ),
        (
            "hub forgejo other-site",
            Unscoped::Unknown("hub forgejo other-site".to_owned()),
            "hub forgejo other-site is no scope it has",
        ),
        (
            "hub data/forgejo",
            Unscoped::NoVolume("data/forgejo".to_owned()),
            "data/forgejo is no volume",
        ),
        (
            "copy forgejo\n",
            Unscoped::NoVolume("forgejo\n".to_owned()),
            "forgejo\\n is no volume",
        ),
    ] {
        let refused = Scope::read(line).expect_err(line);
        assert_eq!(refused, refusal, "{line:?}");
        assert_eq!(said(&refused), words, "{line:?}");
    }
}

/// Verifies: REQ-BACKUP-186. Technique: decision-table over (scope) x
/// (request). Oracle: specification -- a dataset only in a machine's
/// own scope or what the hub returns, the scope's volume alone in a
/// copy's or the hub's, `resume` only in a copy's at another site, never
/// the hub's (replication-review §3.11 catch 7; roadmap M10.24 as
/// changed 2026-12-20).
#[test]
fn a_scope_admits_its_own_requests_and_refuses_every_other_in_the_endpoint_s_words() {
    let own = Scope::Own;
    let returned = Scope::read("returned files").expect("a scope");
    let site = Scope::read("copy forgejo").expect("a scope");
    let other = Scope::read("copy forgejo other-site").expect("a scope");
    let hub = Scope::read("hub forgejo").expect("a scope");
    let dataset = Request::read("send data/files atomos-20261215T020000Z").expect("a request");
    let volume = Request::read("send forgejo atomos-20261215T020000Z 7").expect("a request");
    let another = Request::read("send immich atomos-20261215T020000Z").expect("a request");
    let resume = Request::read(&format!("resume {CUT_SEND}")).expect("a request");
    let admitted =
        |scope: &Scope, request: &Request| scope.admits(request).map_err(|refused| said(&refused));
    for scope in [&own, &returned, &site, &other, &hub] {
        assert_eq!(admitted(scope, &Request::List), Ok(()));
    }
    for scope in [&own, &returned] {
        assert_eq!(admitted(scope, &dataset), Ok(()));
        assert_eq!(
            admitted(scope, &volume),
            Err("forgejo is no dataset of the scope".to_owned())
        );
        assert_eq!(
            admitted(scope, &resume),
            Err("a send is resumed only for a copy at another site".to_owned())
        );
    }
    for scope in [&site, &other, &hub] {
        assert_eq!(admitted(scope, &volume), Ok(()));
        assert_eq!(
            admitted(scope, &another),
            Err("immich is no volume of the scope".to_owned())
        );
        assert_eq!(
            admitted(scope, &dataset),
            Err("data/files is no volume of the scope".to_owned())
        );
    }
    for scope in [&site, &hub] {
        assert_eq!(
            admitted(scope, &resume),
            Err("a send is resumed only for a copy at another site".to_owned())
        );
    }
    assert_eq!(admitted(&other, &resume), Ok(()));
    assert_eq!(own.sender(), Sender::Machine);
    assert_eq!(returned.sender(), Sender::Hub);
    for scope in [&site, &other, &hub] {
        assert_eq!(
            scope.sender(),
            Sender::Home("forgejo".parse().expect("a volume"))
        );
    }
}

/// Verifies: REQ-BACKUP-188, REQ-BACKUP-184, REQ-BACKUP-7. Technique:
/// partition. Oracle: specification -- a volume's send whole and from a
/// GUID, and a resumption incremental and whole, read as its fields and
/// written again as the very line.
#[test]
fn a_copy_s_requests_read_as_they_are_written() {
    for line in [
        "send forgejo atomos-20261215T020000Z".to_owned(),
        "send forgejo atomos-20261215T020000Z 9216473215066402315".to_owned(),
        format!("resume {CUT_SEND}"),
        "resume data/atomos-volumes/forgejo@atomos-20261222T183500Z 42 - 1 0".to_owned(),
    ] {
        let request = Request::read(&line).expect(&line);
        assert_eq!(request.line(), line);
    }
    assert!(matches!(
        Request::read("send forgejo atomos-20261215T020000Z 7"),
        Ok(Request::SendVolume { volume, from: Some(from), .. })
            if volume.to_string() == "forgejo" && from.number() == 7
    ));
    let Ok(Request::Resume(remainder)) = Request::read(&format!("resume {CUT_SEND}")) else {
        panic!("a resumption");
    };
    assert_eq!(
        (
            remainder.snapshot().as_str(),
            remainder.to_guid(),
            remainder.from_guid(),
            remainder.object(),
            remainder.offset()
        ),
        (
            "data/atomos-volumes/forgejo@atomos-20261222T183500Z",
            42,
            Some(41),
            129,
            1_048_576
        )
    );
}

/// Verifies: REQ-BACKUP-183, REQ-BACKUP-7. Technique: partition,
/// syntax. Oracle: specification -- a home's lines
/// (docs/modules/backup.md): a volume's snapshot with its generation and
/// its signature, a volume's bookmark; read and written as themselves,
/// and a volume's snapshot without its generation or its signature, a
/// dataset's with a generation and a generation that is none refused at
/// the line.
#[test]
fn a_home_lists_each_snapshot_with_its_generation_and_signature_or_not_at_all() {
    let volume: Volume = "forgejo".parse().expect("a volume");
    let moment: Moment = "20261215T020000Z".parse().expect("a moment");
    let guid: Guid = "9216473215066402315".parse().expect("a GUID");
    let generation = generation::read("0.7").expect("a generation");
    for (line, listed) in [
        (
            format!("forgejo@atomos-20261215T020000Z 9216473215066402315 0.7 {SIGNED}"),
            Listed::VolumeSnapshot {
                volume: volume.clone(),
                moment: moment.clone(),
                guid,
                generation,
                signature: SIGNED.parse().expect("a signature"),
            },
        ),
        (
            "forgejo#atomos-20261215T020000Z 9216473215066402315".to_owned(),
            Listed::VolumeBookmark {
                volume,
                moment,
                guid,
            },
        ),
    ] {
        assert_eq!(Listed::read(&line), Ok(listed.clone()), "{line}");
        assert_eq!(listed.line(), line);
    }
    for (line, refusal) in [
        (
            format!("forgejo@atomos-20261215T020000Z 1 {SIGNED}"),
            Unlisted::Ungenerated,
        ),
        (
            "forgejo@atomos-20261215T020000Z 1 -".to_owned(),
            Unlisted::Ungenerated,
        ),
        (
            "forgejo@atomos-20261215T020000Z 1 0.7 -".to_owned(),
            Unlisted::Unsigned,
        ),
        (
            "forgejo@atomos-20261215T020000Z 1 0.7 x".to_owned(),
            Unlisted::NoSignature,
        ),
        (
            format!("data/files@atomos-20261215T020000Z 1 0.7 {SIGNED}"),
            Unlisted::NoVolume("data/files".to_owned()),
        ),
        (
            format!("forgejo@atomos-20261215T020000Z 1 0.07 {SIGNED}"),
            Unlisted::NoGeneration {
                word: "0.07".to_owned(),
                why: generation::Error::Number {
                    part: generation::Part::InSite,
                },
            },
        ),
        (
            format!("forgejo@atomos-20261215T020000Z 1 0.4294967296 {SIGNED}"),
            Unlisted::NoGeneration {
                word: "0.4294967296".to_owned(),
                why: generation::Error::Range {
                    part: generation::Part::InSite,
                    most: generation::MOST_IN_SITE,
                },
            },
        ),
        (
            format!("forgejo@atomos-20261215T020000Z 1 -1.7 {SIGNED}"),
            Unlisted::NoGeneration {
                word: "-1.7".to_owned(),
                why: generation::Error::Number {
                    part: generation::Part::Site,
                },
            },
        ),
    ] {
        assert_eq!(Listed::read(&line), Err(refusal), "{line:?}");
    }
}

/// Verifies: REQ-BACKUP-183. Technique: partition. Oracle: the
/// refusals' own words, naming what a home's line lacks.
#[test]
fn every_refusal_of_a_home_s_line_says_what_it_lacks() {
    for (refusal, words) in [
        (
            Unlisted::Ungenerated,
            "a volume's snapshot is listed with the generation it was taken in",
        ),
        (
            Unlisted::Unsigned,
            "a volume's snapshot is listed with its signature, never `-`",
        ),
        (
            Unlisted::NoVolume("data/files".to_owned()),
            "\"data/files\" is not a volume, a name",
        ),
        (
            Unlisted::NoGeneration {
                word: "0.07".to_owned(),
                why: generation::Error::Number {
                    part: generation::Part::InSite,
                },
            },
            "\"0.07\" is not a generation: the in-site part of a generation is no canonical decimal number",
        ),
    ] {
        assert_eq!(said(&refusal), words);
    }
}

/// Verifies: REQ-BACKUP-183. Technique: boundary. Oracle: decision 0127
/// rule 2 -- the generation in a listed line by the one reader: its
/// bounds (`MOST_IN_SITE`, `u32::MAX` for the site), a leading nought,
/// a sign.
#[test]
fn a_listed_generation_is_read_to_its_bounds_and_not_beyond() {
    let line =
        |generation: &str| format!("forgejo@atomos-20261215T020000Z 1 {generation} {SIGNED}");
    for read in [
        "0.0",
        "0.4294967295",
        "4294967295.0",
        "4294967295.4294967295",
    ] {
        let listed = Listed::read(&line(read)).expect(read);
        assert_eq!(listed.line(), line(read));
    }
    for refused in [
        "0.4294967296",
        "4294967296.0",
        "00.1",
        "0.01",
        "+0.1",
        "0.-1",
        "0",
        "0.1.1",
    ] {
        assert!(
            matches!(
                Listed::read(&line(refused)),
                Err(Unlisted::NoGeneration { .. })
            ),
            "{refused}"
        );
    }
}

/// Verifies: REQ-BACKUP-183. Technique: partition, combinatorial over
/// (sender) x (kind of line). Oracle: specification -- a machine lists
/// its datasets, the hub their snapshots, a home its volume's lines
/// and no other's.
#[test]
fn each_sender_lists_only_what_its_scope_reaches() {
    let dataset = "data/files@atomos-20261215T020000Z 1 -\n".to_owned();
    let mark = "data/files#atomos-20261215T020000Z 1\n".to_owned();
    let volume = format!("forgejo@atomos-20261215T020000Z 1 0.7 {SIGNED}\n");
    let volume_mark = "forgejo#atomos-20261215T020000Z 1\n".to_owned();
    let another = format!("immich@atomos-20261215T020000Z 1 0.7 {SIGNED}\n");
    let home = Sender::Home("forgejo".parse().expect("a volume"));
    for (sender, line, read) in [
        (Sender::Machine, &dataset, Ok(())),
        (Sender::Machine, &mark, Ok(())),
        (
            Sender::Machine,
            &volume,
            Err(Mislisted::Foreign { number: 1 }),
        ),
        (
            Sender::Machine,
            &volume_mark,
            Err(Mislisted::Foreign { number: 1 }),
        ),
        (Sender::Hub, &dataset, Ok(())),
        (Sender::Hub, &mark, Err(Mislisted::Bookmark { number: 1 })),
        (Sender::Hub, &volume, Err(Mislisted::Foreign { number: 1 })),
        (home.clone(), &volume, Ok(())),
        (home.clone(), &volume_mark, Ok(())),
        (
            home.clone(),
            &another,
            Err(Mislisted::Foreign { number: 1 }),
        ),
        (
            home.clone(),
            &dataset,
            Err(Mislisted::Foreign { number: 1 }),
        ),
        (home.clone(), &mark, Err(Mislisted::Foreign { number: 1 })),
    ] {
        assert_eq!(
            List::read(line, &sender).map(|_| ()),
            read,
            "{sender:?} {line}"
        );
    }
    assert_eq!(
        said(&Mislisted::Foreign { number: 3 }),
        "its line 3 names what the scope does not reach"
    );
}

/// Verifies: REQ-BACKUP-183. Technique: partition. Oracle: decision 0127
/// rule 9 and replication-review §3.2 -- a home's list read as the
/// chain the copy's and the hub's plans take, its bookmarks and its
/// snapshots' names beside it, and a list whose generation falls
/// refused as contradicting itself.
#[test]
fn a_home_s_list_is_the_chain_its_copies_and_the_hub_pull_by() {
    let text = format!(
        "forgejo#atomos-20261215T010000Z 10\n\
         forgejo@atomos-20261215T020000Z 11 0.1 {SIGNED}\n\
         forgejo@atomos-20261215T021500Z 20 0.2 {SIGNED}\n"
    );
    let list = List::read(&text, &Sender::Home("forgejo".parse().expect("a volume")))
        .expect("a home's list");
    let chain = list.chain().expect("a rising chain");
    let generations: Vec<String> = chain
        .iter()
        .map(|one| one.generation().to_string())
        .collect();
    assert_eq!(generations, ["0.1", "0.2"]);
    assert_eq!(
        chain
            .iter()
            .map(|one| (one.place().number(), one.guid()))
            .collect::<Vec<_>>(),
        [(1, 11), (2, 20)]
    );
    assert_eq!(copies::held_generation(&chain).to_string(), "0.2");
    assert_eq!(list.bookmarks(), [10]);
    assert_eq!(
        list.snapshots(),
        [
            ("atomos-20261215T020000Z".to_owned(), 11),
            ("atomos-20261215T021500Z".to_owned(), 20)
        ]
    );
    // A dataset's lines are none of a volume's, whatever list holds them.
    let own = List::read(
        &format!(
            "data/files#atomos-20261215T010000Z 10\n\
             data/files@atomos-20261215T020000Z 11 {SIGNED}\n"
        ),
        &Sender::Machine,
    )
    .expect("a machine's list");
    assert!(own.snapshots().is_empty() && own.bookmarks().is_empty());
    let falling = format!(
        "forgejo@atomos-20261215T020000Z 11 0.2 {SIGNED}\n\
         forgejo@atomos-20261215T021500Z 20 0.1 {SIGNED}\n"
    );
    let list = List::read(
        &falling,
        &Sender::Home("forgejo".parse().expect("a volume")),
    )
    .expect("a home's list");
    assert_eq!(
        list.chain(),
        Err(Refusal::Inconsistent {
            why: "a snapshot of an earlier generation after a later one's"
        })
    );
}

/// Verifies: REQ-BACKUP-189. Technique: partition. Oracle:
/// replication-review §3.2 -- a volume's place on the hub is its own,
/// beside the machines' place and not within it, whatever a machine is
/// named.
#[test]
fn a_volume_is_kept_on_the_hub_in_a_place_of_its_own() {
    let volume: Volume = "forgejo".parse().expect("a volume");
    assert_eq!(volume_place(&volume), "atomos-volume-backups/forgejo");
    assert_eq!(
        "Forgejo"
            .parse::<Volume>()
            .map_err(|refused| refused.expected),
        Err("a volume, a name")
    );
}
