// SPDX-License-Identifier: Apache-2.0

//! The grammar's lines read and written back, each refusal in its words,
//! and the grammar's properties over what it allows.

use atomos_backup_moment::Moment;
use atomos_replication::copies::{self, Refusal};
use atomos_replication::generation;
use atomos_replication::interval;
use atomos_zfs_model::resume::Unasked;

use crate::request::unresumed;
use crate::{
    Answer, Dataset, Guid, LONGEST_PROPERTY, List, Listed, Mislisted, Request, Scope, Sender,
    Signature, Unanswered, Unlisted, Unrequested, Unscoped, Volume, principal,
};

/// A signature as the snapshots' program keeps it: `ssh-keygen -Y sign`
/// over a snapshot's line, by a key made for this alone, its armour taken
/// away.
pub(crate) const SIGNED: &str = "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg+i76qsecC5O9EeN/H4w9YyOJDjCcCorrqNHKQcEn8pMAAAANYXRvbW9zLWJhY2t1cAAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEDgS6akbGrCEp/axc8g9VhWxoHC3NzQdWod23jdNve44Bi9vEpBlPmlUkOHNUKV/lTacNE8fADWXpK9Y/shnPcD";

/// The remainder of a raw incremental send of the volume `forgejo` on the
/// home, cut short, as a copy at another site asks it.
const CUT_SEND: &str = "data/atomos-volumes/forgejo@atomos-20261222T183500Z 42 41 129 1048576";

/// What the endpoint says of `resume` with other than five words.
const RESUME_ARITY: &str =
    "resume takes a snapshot, its GUID, the GUID it goes on from or -, an object and an offset";

/// What a refusal says, whole.
pub(crate) fn said(refusal: &impl std::error::Error) -> String {
    atomos_error::said(refusal)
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
        assert_eq!(Guid::new(number), Some(guid));
    }
    assert_eq!(Guid::new(0), None);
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
    // Five words that are no remainder's shape, which no line one space
    // apart reaches, are said as `resume`'s arity all the same.
    assert_eq!(unresumed(Unasked::Shape), Unrequested::ResumeArity);
}

/// Verifies: REQ-BACKUP-6, REQ-BACKUP-7, REQ-BACKUP-19. Technique:
/// partition, syntax, boundary. Oracle: specification -- each production
/// of a list's line (docs/modules/backup.md), a snapshot signed and
/// unsigned, of the least size and the greatest (speed-r9), and a
/// bookmark, its line written again as itself; a deposit's are
/// [`crate::deposits`]'s.
#[test]
fn each_kind_of_line_a_list_has_reads_as_it_is_written() {
    let dataset: Dataset = "data/files".parse().expect("a dataset");
    let moment: Moment = "20261215T020000Z".parse().expect("a moment");
    let guid: Guid = "9216473215066402315".parse().expect("a GUID");
    for (line, listed) in [
        (
            format!("data/files@atomos-20261215T020000Z 9216473215066402315 4194304 {SIGNED}"),
            Listed::Snapshot {
                dataset: dataset.clone(),
                moment: moment.clone(),
                guid,
                size: 4_194_304,
                signature: Some(SIGNED.parse().expect("a signature")),
            },
        ),
        (
            "data/files@atomos-20261215T020000Z 9216473215066402315 0 -".to_owned(),
            Listed::Snapshot {
                dataset: dataset.clone(),
                moment: moment.clone(),
                guid,
                size: 0,
                signature: None,
            },
        ),
        (
            "data/files@atomos-20261215T020000Z 9216473215066402315 18446744073709551615 -"
                .to_owned(),
            Listed::Snapshot {
                dataset: dataset.clone(),
                moment: moment.clone(),
                guid,
                size: u64::MAX,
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
/// first fault in the fields' order said; a snapshot's line without its
/// size, as it was before speed-r9, is no line of the list.
#[test]
fn a_line_that_is_none_of_the_list_s_is_refused_for_its_first_fault() {
    for (line, refusal) in [
        ("", Unlisted::Unshaped),
        ("data/files@atomos-20261215T020000Z", Unlisted::Unshaped),
        ("data/files@atomos-20261215T020000Z 1 -", Unlisted::Unshaped),
        ("data/files@atomos-20261215T020000Z 1", Unlisted::Unshaped),
        ("data/files#atomos-20261215T020000Z 1 -", Unlisted::Unshaped),
        (
            "data/files@atomos-20261215T020000Z 1 0 - x",
            Unlisted::Unshaped,
        ),
        ("data/files@atomos-20261215T020000Z 1  -", Unlisted::Spaced),
        (" data/files#atomos-20261215T020000Z 1", Unlisted::Spaced),
        ("data/files#atomos-20261215T020000Z 1 ", Unlisted::Spaced),
        (
            "data/@atomos-20261215T020000Z 0 0 x",
            Unlisted::NoDataset("data/".to_owned()),
        ),
        (
            "Data@atomos-20261215T020000Z 0 0 x",
            Unlisted::NoVolume("Data".to_owned()),
        ),
        (
            "data/files@20261215T020000Z 0 0 x",
            Unlisted::NoSnapshot("20261215T020000Z".to_owned()),
        ),
        (
            "data/files#atomos-20261215T020000Z#x 1",
            Unlisted::NoSnapshot("atomos-20261215T020000Z#x".to_owned()),
        ),
        (
            "data/files@atomos-20261215T020000Z 01 0 x",
            Unlisted::NoGuid("01".to_owned()),
        ),
        (
            "data/files@atomos-20261215T020000Z 1 - x",
            Unlisted::NoSize("-".to_owned()),
        ),
        (
            "data/files@atomos-20261215T020000Z 1 01 -",
            Unlisted::NoSize("01".to_owned()),
        ),
        (
            "data/files@atomos-20261215T020000Z 1 +1 -",
            Unlisted::NoSize("+1".to_owned()),
        ),
        (
            "data/files@atomos-20261215T020000Z 1 18446744073709551616 -",
            Unlisted::NoSize("18446744073709551616".to_owned()),
        ),
        (
            "data/files@atomos-20261215T020000Z 1 0.7 -",
            Unlisted::NoSize("0.7".to_owned()),
        ),
        (
            "data/files@atomos-20261215T020000Z 1 0 x",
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
            Unlisted::NoSize("01".to_owned()),
            "\"01\" is not a size, a whole number of bytes without a leading zero",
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
/// itself; a deposit's lines in a list are [`crate::deposits`]'s.
#[test]
fn a_list_is_read_whole_as_its_sender_may_answer_it() {
    let snapshot = "data/files@atomos-20261215T020000Z 9216473215066402315 4096 -\n";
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
/// the hub's (replication-review §3.11 catch 7; roadmap M10.24 as changed
/// 2026-12-20).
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
/// dataset's with a generation in its size's place and a generation that
/// is none refused at the line.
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
            Unlisted::Unshaped,
        ),
        (
            "forgejo@atomos-20261215T020000Z 1 -".to_owned(),
            Unlisted::Unshaped,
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
            Unlisted::NoSize("0.7".to_owned()),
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
    let dataset = "data/files@atomos-20261215T020000Z 1 4096 -\n".to_owned();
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
             data/files@atomos-20261215T020000Z 11 4096 {SIGNED}\n"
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

/// Verifies: REQ-BACKUP-1. Technique: partition, syntax. Oracle:
/// specification -- the answer's two shapes (docs/modules/backup.md), each
/// read back as written, a refusal's reason held to the words the endpoint
/// writes and a client's words in it escaped.
#[test]
fn each_answer_reads_as_it_is_written_and_a_refusal_says_its_reason_in_printable_words() {
    for (answer, line) in [
        (Answer::Given, "given\n"),
        (
            Answer::refused("data/files is no dataset of the scope"),
            "refused data/files is no dataset of the scope\n",
        ),
        (
            Answer::refused("  a  reason\twith\u{1b}[2J escapes "),
            "refused a reason\\twith\\u{1b}[2J escapes\n",
        ),
        (Answer::refused(" "), "refused nothing said\n"),
    ] {
        assert_eq!(answer.line(), line);
        let read = Answer::read(line.strip_suffix('\n').expect("ended")).expect(line);
        assert_eq!(read, answer);
    }
    let Answer::Refused(reason) = Answer::refused("list takes nothing") else {
        panic!("a refusal is refused");
    };
    assert_eq!(reason.as_str(), "list takes nothing");
}

/// Verifies: REQ-BACKUP-1. Technique: partition. Oracle: specification --
/// neither shape, or a reason the endpoint never writes, refused in words
/// that escape what the other side sent.
#[test]
fn a_line_that_is_no_answer_is_refused_in_words_that_escape_it() {
    for (line, refusal, words) in [
        (
            "",
            Unanswered::Unshaped(String::new()),
            "nothing is neither `given` nor `refused <why>`",
        ),
        (
            "given now",
            Unanswered::Unshaped("given now".to_owned()),
            "given now is neither `given` nor `refused <why>`",
        ),
        (
            "refused",
            Unanswered::Unshaped("refused".to_owned()),
            "refused is neither `given` nor `refused <why>`",
        ),
        (
            "refused ",
            Unanswered::Unwritten(String::new()),
            "nothing is no reason the endpoint writes",
        ),
        (
            "refused two  spaces",
            Unanswered::Unwritten("two  spaces".to_owned()),
            "two  spaces is no reason the endpoint writes",
        ),
        (
            "refused a\u{1b}[2J",
            Unanswered::Unwritten("a\u{1b}[2J".to_owned()),
            "a\\u{1b}[2J is no reason the endpoint writes",
        ),
    ] {
        let refused = Answer::read(line).expect_err(line);
        assert_eq!(refused, refusal, "{line:?}");
        assert_eq!(said(&refused), words, "{line:?}");
    }
}

/// Verifies: REQ-BACKUP-1. Technique: partition. Oracle: specification --
/// decision 0098's principals, `<kind>:<machine>`, the backup's for the
/// machine whose endpoint is asked.
#[test]
fn a_connection_is_made_for_the_backup_of_the_machine_it_asks() {
    assert_eq!(principal("files"), "backup:files");
    assert_ne!(principal("files"), principal("keeper"));
}

/// The settings each side of the endpoint reads, as the build writes them.
mod settings {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use crate::Scope;
    use crate::settings::{Admitted, Reached, Reaching, Served, Unsettled};

    /// A hub's endpoint: what it received below `tank`, the machine
    /// `files` admitted to it from an IPv6 address; and the machine's own,
    /// its hub admitted to two datasets.
    fn served() -> [Served; 2] {
        [
            Served {
                machine: "keeper".to_owned(),
                sent: Vec::new(),
                holding: Some("tank".to_owned()),
                admitted: vec![Admitted {
                    name: "files".to_owned(),
                    scope: Scope::Returned("files".parse().expect("a machine")),
                    address: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 20)),
                    key: [7; 32],
                }],
            },
            Served {
                machine: "files".to_owned(),
                sent: vec![
                    "data/srv".parse().expect("a dataset"),
                    "data/atomos-journal".parse().expect("a dataset"),
                ],
                holding: None,
                admitted: vec![Admitted {
                    name: "keeper".to_owned(),
                    scope: Scope::Own,
                    address: IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2)),
                    key: [9; 32],
                }],
            },
        ]
    }

    /// Verifies: REQ-BACKUP-6, REQ-SEC-17. Technique: partition. Oracle:
    /// specification -- what the build writes for either side reads back
    /// as it was, in the one form of settings (decision 0367), a line each.
    #[test]
    fn each_side_s_settings_read_back_as_the_build_writes_them() {
        for served in served() {
            let text = served.text().expect("written");
            assert_eq!(Served::read(&text), Ok(served.clone()), "{text}");
        }
        let [_, files] = served();
        let text = files.text().expect("written");
        assert!(
            text.starts_with(
                "# Written by atomos: what the backup's endpoint answers for (Q-454).\n"
            ),
            "{text}"
        );
        assert!(
            text.ends_with(
                "machine files\nsent data/srv\nsent data/atomos-journal\nadmitted keeper 10.9.0.2 \
                 CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk= own\n"
            ),
            "{text}"
        );
        assert_eq!(
            files.admitting("keeper").map(|kept| &kept.scope),
            Some(&Scope::Own)
        );
        assert_eq!(files.admitting("files"), None);
        let reaching = Reaching {
            machine: "files".to_owned(),
            reached: vec![Reached {
                name: "keeper".to_owned(),
                address: IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2)),
                spki: vec![48, 3, 1, 2, 3],
            }],
        };
        let text = reaching.text().expect("written");
        assert!(
            text.ends_with("machine files\nreached keeper 10.9.0.2 MAMBAgM=\n"),
            "{text}"
        );
        let read = Reaching::read(&text).expect("read");
        assert_eq!(read, reaching);
        assert_eq!(read.of("keeper"), reaching.reached.first());
        assert_eq!(read.of("files"), None);
    }

    /// Verifies: REQ-BACKUP-6. Technique: partition.
    /// Oracle: specification -- a value that is not its setting's is
    /// refused naming its line, the setting and what a value of it is;
    /// a setting missing, the form's own words.
    #[test]
    fn a_setting_of_no_value_of_its_own_is_refused_naming_its_line() {
        let key = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";
        for (text, line, name, value, expected) in [
            ("machine Files\n", 1, "machine", "Files", "a machine's name"),
            (
                "machine files\nsent data\n",
                2,
                "sent",
                "data",
                "a dataset, <pool>/<dataset>",
            ),
            (
                "machine files\nholding 1tank\n",
                2,
                "holding",
                "1tank",
                "a pool's name",
            ),
        ] {
            assert_eq!(
                Served::read(text),
                Err(Unsettled::Value {
                    line,
                    name,
                    value: value.to_owned(),
                    expected,
                }),
                "{text}"
            );
        }
        let admitted = "a machine, an address, an Ed25519 key in base64 and a scope";
        for value in [
            format!("keeper 10.9.0.2 {key}"),
            format!("keeper 10.9.0.2 {key} mine"),
            format!("keeper 10.9.0.2 {key} returned Files"),
            format!("keeper 10.9.0.256 {key} own"),
            format!("Keeper 10.9.0.2 {key} own"),
            "keeper 10.9.0.2 CQkJ own".to_owned(),
            "keeper 10.9.0.2 CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk own".to_owned(),
        ] {
            let text = format!("machine files\nadmitted {value}\n");
            assert_eq!(
                Served::read(&text),
                Err(Unsettled::Value {
                    line: 2,
                    name: "admitted",
                    value: value.clone(),
                    expected: admitted,
                }),
                "{value}"
            );
        }
        let twice = format!(
            "machine files\nadmitted keeper 10.9.0.2 {key} own\nadmitted keeper 10.9.0.2 {key} \
             returned keeper\n"
        );
        assert_eq!(
            Served::read(&twice),
            Err(Unsettled::Value {
                line: 3,
                name: "admitted",
                value: format!("keeper 10.9.0.2 {key} returned keeper"),
                expected: "a machine no other line admits",
            })
        );
    }

    /// Verifies: REQ-BACKUP-210. Technique: partition.
    /// Oracle: specification -- a client's endpoint line that is not one is
    /// refused naming its line; a setting missing, repeated or unknown, the
    /// form's own words, on either side.
    #[test]
    fn a_reached_line_of_no_value_of_its_own_is_refused_naming_its_line() {
        let reached = "a machine, an address and a public key's DER in base64";
        for value in [
            "keeper 10.9.0.2",
            "Keeper 10.9.0.2 MAMBAgM=",
            "keeper nowhere MAMBAgM=",
            "keeper 10.9.0.2 MAMBAgM",
            "keeper 10.9.0.2 =",
        ] {
            let text = format!("machine files\nreached {value}\n");
            assert_eq!(
                Reaching::read(&text),
                Err(Unsettled::Value {
                    line: 2,
                    name: "reached",
                    value: value.to_owned(),
                    expected: reached,
                }),
                "{value}"
            );
        }
        assert_eq!(
            Reaching::read("machine -files\n"),
            Err(Unsettled::Value {
                line: 1,
                name: "machine",
                value: "-files".to_owned(),
                expected: "a machine's name",
            })
        );
        for text in [
            "sent data/srv\n",
            "machine files\nmachine files\n",
            "machine files\nheld x\n",
        ] {
            assert!(
                matches!(Served::read(text), Err(Unsettled::Form(_))),
                "{text}"
            );
            assert!(
                matches!(Reaching::read(text), Err(Unsettled::Form(_))),
                "{text}"
            );
        }
    }
}

mod properties {
    //! The grammar's properties over every line it allows (§7a).

    use std::ops::RangeInclusive;

    use atomos_replication::generation;
    use proptest::prelude::*;

    use crate::{Answer, List, Listed, Mislisted, Request, Scope, Sender};

    /// A name by the one grammar, `longest` characters at most: a lowercase
    /// letter, then lowercase letters, digits and hyphens, no hyphen last.
    fn name(longest: usize) -> impl Strategy<Value = String> {
        proptest::string::string_regex(&format!("[a-z]([a-z0-9-]{{0,{}}}[a-z0-9])?", longest - 2))
            .expect("a name's expression")
    }

    /// A dataset as the machine names it, `<pool>/<dataset>`, from the
    /// grammar docs/modules/backup.md states: a pool's name of 32
    /// characters at most and a dataset's of 63.
    fn dataset() -> impl Strategy<Value = String> {
        (name(32), name(63)).prop_map(|(pool, name)| format!("{pool}/{name}"))
    }

    /// A moment, `YYYYMMDDTHHMMSSZ`, of a second every month has, from
    /// 1970: the 1st to the 28th day, hours 00 to 23, minutes and seconds
    /// 00 to 59.
    const MOMENT: &str = "(19[7-9][0-9]|[2-9][0-9]{3})(0[1-9]|1[0-2])(0[1-9]|1[0-9]|2[0-8])T([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9]Z";

    /// A signature as the snapshots' program joins it: base64 of some
    /// bytes.
    fn signature() -> impl Strategy<Value = String> {
        proptest::collection::vec(any::<u8>(), 1..=96)
            .prop_map(|bytes| atomos_cryptography::base64::encode(&bytes))
    }

    /// A deposit's line, from the grammar docs/modules/backup.md states:
    /// `deposit`, a pool or `<pool>/<dataset>`, then the fingerprint
    /// (`SHA256:` and its digest), the share and the key, each the one
    /// unpadded base64 of its bytes, as its reader takes it -- of 32 bytes,
    /// 43 characters whose last carries 4 bits and leaves its lowest two
    /// zero; of 48 bytes, 64 characters, the last any of the alphabet --
    /// and the machine's signature, never `-`. Drawn from the grammar, not
    /// wrapped: a key wrapped per case would cost a key made and an X25519
    /// agreement each.
    fn deposit() -> impl Strategy<Value = String> {
        const OF_32_BYTES: &str = "[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]";
        (
            prop_oneof![name(32), dataset()],
            OF_32_BYTES,
            OF_32_BYTES,
            "[A-Za-z0-9+/]{64}",
            signature(),
        )
            .prop_map(|(opens, fingerprint, share, key, signature)| {
                format!("deposit {opens} SHA256:{fingerprint} {share} {key} {signature}")
            })
    }

    /// `lines` but for each deposit of a pool or dataset deposited on a
    /// line before: a list holds one deposit of each.
    fn one_deposit_each(lines: Vec<String>) -> Vec<String> {
        let mut deposited = Vec::new();
        lines
            .into_iter()
            .filter(|line| match line.split(' ').collect::<Vec<_>>()[..] {
                ["deposit", opens, ..] if deposited.contains(&opens.to_owned()) => false,
                ["deposit", opens, ..] => {
                    deposited.push(opens.to_owned());
                    true
                }
                _ => true,
            })
            .collect()
    }

    /// The lines of a list, from the grammar, as many as `lines` says: a
    /// deposit of each pool and dataset at most, and bookmarks where
    /// `bookmarks` says so ([`listed`]).
    fn lines(bookmarks: bool, lines: std::ops::Range<usize>) -> impl Strategy<Value = Vec<String>> {
        proptest::collection::vec(listed(bookmarks), lines).prop_map(one_deposit_each)
    }

    /// A line of a list, from the grammar: a snapshot of any size, signed
    /// or not, a deposit, or -- from a machine alone -- a bookmark.
    fn listed(bookmarks: bool) -> BoxedStrategy<String> {
        let snapshot = (
            dataset(),
            MOMENT,
            1..=u64::MAX,
            any::<u64>(),
            proptest::option::of(signature()),
        )
            .prop_map(|(dataset, moment, guid, size, signature)| {
                format!(
                    "{dataset}@atomos-{moment} {guid} {size} {}",
                    signature.as_deref().unwrap_or("-")
                )
            });
        let bookmark = (dataset(), MOMENT, 1..=u64::MAX)
            .prop_map(|(dataset, moment, guid)| format!("{dataset}#atomos-{moment} {guid}"));
        if bookmarks {
            prop_oneof![snapshot, deposit(), bookmark].boxed()
        } else {
            prop_oneof![snapshot, deposit()].boxed()
        }
    }

    /// The in-site parts a generation is drawn from: every count of homes a
    /// site holds, up to its most (decision 0127 rule 2, as amended
    /// 2026-12-30: atomos's own bound, no longer Kubernetes' `int32`).
    const IN_SITE: RangeInclusive<u32> = 0..=generation::MOST_IN_SITE;

    /// A generation as decision 0127 rule 2 writes it: the site's token and
    /// the one in the site, canonical decimal, the latter within
    /// [`IN_SITE`].
    fn generation() -> impl Strategy<Value = String> {
        (any::<u32>(), IN_SITE).prop_map(|(site, in_site)| format!("{site}.{in_site}"))
    }

    /// Verifies: REQ-REPLICATION-11, REQ-BACKUP-7. Technique: boundary.
    /// Oracle: specification -- decision 0127 rule 2 as amended 2026-12-30:
    /// the lists' generations are drawn over every in-site part a site
    /// counts, from nought to its most, so that the half above Kubernetes'
    /// former `int32` is read too.
    #[test]
    fn the_drawn_generations_reach_the_most_a_site_counts() {
        assert_eq!(
            (*IN_SITE.start(), *IN_SITE.end()),
            (0, generation::MOST_IN_SITE)
        );
    }

    /// A line of a home's list of `volume`, from the grammar: a snapshot
    /// with its generation and signature, or a bookmark.
    fn volume_listed(volume: &str) -> BoxedStrategy<String> {
        let snapshot = (
            Just(volume.to_owned()),
            MOMENT,
            1..=u64::MAX,
            generation(),
            signature(),
        )
            .prop_map(|(volume, moment, guid, generation, signature)| {
                format!("{volume}@atomos-{moment} {guid} {generation} {signature}")
            });
        let bookmark = (Just(volume.to_owned()), MOMENT, 1..=u64::MAX)
            .prop_map(|(volume, moment, guid)| format!("{volume}#atomos-{moment} {guid}"));
        prop_oneof![snapshot, bookmark].boxed()
    }

    /// A request, from the grammar: `list`, `send` of a dataset's or a
    /// volume's snapshot, whole or from a GUID, or `resume` of the remainder
    /// of a send, whole or from a GUID.
    fn request() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("list".to_owned()),
            (
                prop_oneof![dataset(), name(63)],
                MOMENT,
                proptest::option::of(1..=u64::MAX)
            )
                .prop_map(|(named, moment, from)| match from {
                    Some(from) => format!("send {named} atomos-{moment} {from}"),
                    None => format!("send {named} atomos-{moment}"),
                }),
            (
                dataset(),
                MOMENT,
                1..=u64::MAX,
                proptest::option::of(1..=u64::MAX),
                any::<u64>(),
                any::<u64>()
            )
                .prop_map(|(dataset, moment, to, from, object, offset)| {
                    let from = from.map_or_else(|| "-".to_owned(), |from| from.to_string());
                    format!("resume {dataset}@atomos-{moment} {to} {from} {object} {offset}")
                }),
        ]
    }

    /// A scope, from the grammar docs/modules/backup.md states: `own`,
    /// `returned <machine>`, `copy <volume> [other-site]`, `hub <volume>`.
    fn scope() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("own".to_owned()),
            name(63).prop_map(|machine| format!("returned {machine}")),
            (name(63), any::<bool>()).prop_map(|(volume, other)| {
                if other {
                    format!("copy {volume} other-site")
                } else {
                    format!("copy {volume}")
                }
            }),
            name(63).prop_map(|volume| format!("hub {volume}")),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-BACKUP-1, REQ-BACKUP-7, REQ-BACKUP-184,
        /// REQ-BACKUP-188. Technique: property. Oracle: relation -- a
        /// request generated from the grammar docs/modules/backup.md states
        /// reads, and is written again as the very line.
        #[test]
        fn every_request_the_grammar_allows_reads_and_is_written_as_it_was(
            line in request(),
        ) {
            let request = Request::read(&line);
            prop_assert!(request.is_ok(), "{line:?}: {request:?}");
            prop_assert_eq!(request.map(|request| request.line()), Ok(line));
        }

        /// Verifies: REQ-BACKUP-6, REQ-BACKUP-7. Technique: property.
        /// Oracle: relation -- a list of up to eight lines generated from
        /// the grammar, a bookmark in a machine's alone and a deposit of
        /// each pool and dataset at most in either, reads for its sender and
        /// is written again as the very text, each line as its own line.
        #[test]
        fn every_list_the_grammar_allows_reads_and_is_written_as_it_was(
            (sender, lines) in prop_oneof![
                lines(true, 0..8).prop_map(|lines| (Sender::Machine, lines)),
                lines(false, 0..8).prop_map(|lines| (Sender::Hub, lines)),
                proptest::collection::vec(volume_listed("forgejo"), 0..8)
                    .prop_map(|lines| (Sender::Home("forgejo".parse().expect("a volume")), lines)),
            ],
        ) {
            let text: String = lines.iter().flat_map(|line| [line.as_str(), "\n"]).collect();
            let list = List::read(&text, &sender);
            prop_assert!(list.is_ok(), "{text:?}: {list:?}");
            let list = list.map_err(|refusal| TestCaseError::fail(atomos_error::said(&refusal)))?;
            prop_assert_eq!(list.entries.len(), lines.len());
            for (listed, line) in list.entries.iter().zip(&lines) {
                prop_assert_eq!(&listed.line(), line);
                prop_assert_eq!(&Listed::read(line), &Ok(listed.clone()));
            }
            prop_assert_eq!(list.text(), text);
        }

        /// Verifies: REQ-BACKUP-182, REQ-BACKUP-7. Technique: property.
        /// Oracle: relation -- a scope generated from the grammar reads, and
        /// is written again as the very words.
        #[test]
        fn every_scope_the_grammar_allows_reads_and_is_written_as_it_was(line in scope()) {
            let scope = Scope::read(&line);
            prop_assert!(scope.is_ok(), "{line:?}: {scope:?}");
            prop_assert_eq!(scope.map(|scope| scope.line()), Ok(line));
        }

        /// Verifies: REQ-BACKUP-6. Technique: property. Oracle: invariant
        /// -- a prefix of a list generated from the grammar that ends
        /// between two lines is the list of the lines before it, and every
        /// other prefix is refused as unended.
        #[test]
        fn a_list_cut_short_is_refused_unless_it_ends_between_two_lines(
            lines in lines(true, 1..4),
            cut in any::<prop::sample::Index>(),
        ) {
            let text: String = lines.iter().flat_map(|line| [line.as_str(), "\n"]).collect();
            let at = cut.index(text.len());
            let prefix = &text[..at];
            let read = List::read(prefix, &Sender::Machine);
            if prefix.is_empty() || prefix.ends_with('\n') {
                let whole = prefix.matches('\n').count();
                prop_assert_eq!(read.map(|list| list.entries.len()), Ok(whole));
            } else {
                prop_assert_eq!(read, Err(Mislisted::Unended));
            }
        }

        /// Verifies: REQ-BACKUP-1, REQ-BACKUP-6. Technique: property,
        /// syntax. Oracle: invariant -- a character of none of the
        /// grammar's alphabets (no `!`, quote, semicolon, dollar, control
        /// character or character past ASCII), put anywhere in a request or
        /// a list's line generated from the grammar, makes it refused.
        #[test]
        fn a_line_with_a_byte_of_no_field_s_alphabet_is_refused_wherever_it_stands(
            request in request(),
            listed in prop_oneof![listed(true), volume_listed("forgejo")],
            foreign in prop::sample::select(vec!["!", "'", ";", "\t", "\0", "\u{e9}", "$"]),
            at in any::<prop::sample::Index>(),
        ) {
            let mut request = request;
            request.insert_str(at.index(request.len() + 1), foreign);
            prop_assert!(Request::read(&request).is_err(), "{request:?}");
            let mut listed = listed;
            listed.insert_str(at.index(listed.len() + 1), foreign);
            prop_assert!(Listed::read(&listed).is_err(), "{listed:?}");
        }

        /// Verifies: REQ-BACKUP-1. Technique: property. Oracle: relation --
        /// whatever reason a refusal is made for, the line it writes reads
        /// back as the same refusal, and the reason holds printable ASCII
        /// and single spaces alone.
        #[test]
        fn every_refusal_reads_back_as_written_whatever_its_reason(why in ".{0,200}") {
            let answer = Answer::refused(&why);
            let line = answer.line();
            let body = line.strip_suffix('\n');
            prop_assert!(body.is_some());
            let body = body.unwrap_or_default();
            prop_assert!(!body.contains('\n'));
            prop_assert_eq!(Answer::read(body), Ok(answer));
        }
    }

    /// An endpoint's settings, from what the build writes: a machine's
    /// name, its datasets, a pool it holds or none, and the keys it admits,
    /// each from an IPv4 or IPv6 address, in any scope the grammar has.
    fn served() -> impl Strategy<Value = crate::settings::Served> {
        use crate::settings::{Admitted, Served};
        let admitted = (
            name(63),
            scope(),
            any::<std::net::IpAddr>(),
            any::<[u8; 32]>(),
        )
            .prop_map(|(name, scope, address, key)| Admitted {
                name,
                scope: Scope::read(&scope).expect("a scope"),
                address,
                key,
            });
        (
            name(63),
            proptest::collection::vec(dataset(), 0..4),
            proptest::option::of(name(32)),
            proptest::collection::vec(admitted, 0..4),
        )
            .prop_filter("each machine admitted once", |(_, _, _, admitted)| {
                let mut names: Vec<&str> = admitted.iter().map(|one| one.name.as_str()).collect();
                names.sort_unstable();
                names.windows(2).all(|pair| pair[0] != pair[1])
            })
            .prop_map(|(machine, sent, holding, admitted)| Served {
                machine,
                sent: sent
                    .iter()
                    .map(|dataset| dataset.parse().expect("a dataset"))
                    .collect(),
                holding,
                admitted,
            })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-BACKUP-207, REQ-BACKUP-208. Technique: property.
        /// Oracle: relation -- an endpoint's settings, as the build writes
        /// them, read back as they were, a client's beside them.
        #[test]
        fn every_endpoint_s_settings_read_back_as_written(served in served()) {
            let text = served.text().expect("written");
            prop_assert_eq!(crate::settings::Served::read(&text), Ok(served.clone()));
            let reaching = crate::settings::Reaching {
                machine: served.machine.clone(),
                reached: served
                    .admitted
                    .iter()
                    .map(|admitted| crate::settings::Reached {
                        name: admitted.name.clone(),
                        address: admitted.address,
                        spki: admitted.key.to_vec(),
                    })
                    .collect(),
            };
            let text = reaching.text().expect("written");
            prop_assert_eq!(crate::settings::Reaching::read(&text), Ok(reaching));
        }
    }
}

/// What was asked, given in frames and taken by the one reader
/// (D-20270101-1455-7).
mod frames {
    use std::io::{BufRead as _, Cursor, Read as _, Write as _};

    use proptest::prelude::*;

    use crate::frame::{Giving, LONGEST_FRAME, Misframed, Taking, frame_length};

    /// A machine's list of two snapshots, as `list` gives it: cut at the
    /// end of its first line it would read as a shorter list.
    const LISTED: &[u8] = b"data/files@atomos-20261214T020000Z 11 102400 QQ==\n\
                             data/files@atomos-20261215T020000Z 13 112640 -\n";

    /// `parts` given as one answer, each written as a write of its own,
    /// and ended.
    fn given(parts: &[&[u8]]) -> Vec<u8> {
        let mut giving = Giving::new(Vec::new());
        for part in parts {
            giving.write_all(part).expect("written");
        }
        giving.end().expect("ended")
    }

    /// The answer `connection` holds read whole by the one reader: its
    /// first line, and what its frames hold where it is given; or what
    /// ended it early.
    fn taken(connection: &[u8]) -> Result<(String, Vec<u8>), std::io::Error> {
        let mut connection = Cursor::new(connection);
        let mut line = String::new();
        connection.read_line(&mut line)?;
        let mut body = Vec::new();
        if line == "given\n" {
            let mut taking = Taking::new(&mut connection);
            taking.read_to_end(&mut body)?;
            assert!(taking.ended(), "read to its frame of none");
        }
        Ok((line, body))
    }

    /// A reader that takes the connection's end for the answer's -- what
    /// the frames are there to forbid: the breaker of
    /// [`an_answer_cut_at_any_byte_is_never_taken_whole`].
    fn to_the_connection_s_end(connection: &[u8]) -> Result<(String, Vec<u8>), std::io::Error> {
        let mut connection = Cursor::new(connection);
        let mut line = String::new();
        connection.read_line(&mut line)?;
        let mut body = Vec::new();
        let mut length = String::new();
        while connection.read_line(&mut length)? > 0 {
            let bytes = frame_length(length.trim_end_matches('\n')).map_err(|misframed| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, misframed)
            })?;
            let mut frame = Vec::new();
            connection
                .by_ref()
                .take(bytes as u64)
                .read_to_end(&mut frame)?;
            body.extend(frame);
            length.clear();
        }
        Ok((line, body))
    }

    /// A reader of one answer on a connection: its first line and what its
    /// frames hold, or what ended it early.
    type Reader = fn(&[u8]) -> Result<(String, Vec<u8>), std::io::Error>;

    /// The cuts of `whole` -- every one from its first byte to the one
    /// before its last -- that `reader` takes for a given answer.
    fn cuts_taken_whole(whole: &[u8], reader: Reader) -> Vec<usize> {
        (0..whole.len())
            .filter(|&at| matches!(reader(&whole[..at]), Ok((line, _)) if line == "given\n"))
            .collect()
    }

    /// Verifies: REQ-BACKUP-222. Technique: boundary, syntax. Oracle:
    /// specification -- a length in decimal digits with no leading zero,
    /// from none to [`LONGEST_FRAME`].
    #[test]
    fn a_frame_s_length_is_its_decimal_digits_up_to_the_longest_frame() {
        for (line, length) in [("0", 0), ("1", 1), ("4096", 4096), ("65536", LONGEST_FRAME)] {
            assert_eq!(frame_length(line), Ok(length), "{line}");
        }
        for (line, refused) in [
            ("", Misframed::Unshaped),
            ("00", Misframed::Unshaped),
            ("01", Misframed::Unshaped),
            ("-1", Misframed::Unshaped),
            ("+1", Misframed::Unshaped),
            (" 1", Misframed::Unshaped),
            ("1a", Misframed::Unshaped),
            ("65537", Misframed::Long),
            ("99999999999999999999999", Misframed::Long),
        ] {
            assert_eq!(frame_length(line), Err(refused), "{line:?}");
        }
    }

    /// Verifies: REQ-BACKUP-222. Technique: boundary. Oracle: the bytes
    /// written -- a list, and a stream of several frames one of which is
    /// [`LONGEST_FRAME`] long, written by [`Giving`] and read by
    /// [`Taking`], read back equal byte for byte, at its frame of none;
    /// and an answer given with nothing is the frame of none alone.
    #[test]
    fn a_list_and_a_stream_given_in_frames_read_back_as_they_were_written() {
        let answer = given(&[LISTED]);
        assert_eq!(
            taken(&answer).expect("whole"),
            ("given\n".to_owned(), LISTED.to_vec())
        );
        let longest: Vec<u8> = (0..LONGEST_FRAME)
            .map(|at| u8::try_from(at % 251).expect("below 251"))
            .collect();
        let parts: [&[u8]; 4] = [b"stream", &longest, &longest[..1000], b"end"];
        let answer = given(&parts);
        // The stream's first frame, then one of the longest.
        let longest_after = format!("6\nstream{LONGEST_FRAME}\n");
        assert!(
            answer.starts_with(format!("given\n{longest_after}").as_bytes()),
            "a frame of the longest"
        );
        assert_eq!(
            taken(&answer).expect("whole"),
            ("given\n".to_owned(), parts.concat())
        );
        assert_eq!(given(&[]), b"given\n0\n");
        // Nothing is read past the frame of none.
        let mut taking = Taking::new(&answer["given\n".len()..]);
        let mut body = Vec::new();
        taking.read_to_end(&mut body).expect("whole");
        assert_eq!(taking.read(&mut [0; 1]).expect("nothing more"), 0);
        assert!(taking.ended());
    }

    /// Verifies: REQ-BACKUP-222. Technique: fault-injection -- a list's
    /// and a stream's answer cut at every byte, a cut at a line's end among
    /// them. Oracle: specification -- never whole before its frame of none;
    /// each cut refused as an answer cut short. Breaker: a reader that
    /// takes the connection's end for the answer's end
    /// ([`to_the_connection_s_end`]), which takes cuts whole.
    #[test]
    fn an_answer_cut_at_any_byte_is_never_taken_whole() {
        let stream = vec![9_u8; LONGEST_FRAME + 3];
        for whole in [given(&[LISTED]), given(&[b"first", &stream])] {
            assert_eq!(cuts_taken_whole(&whole, taken), Vec::<usize>::new());
            for at in 0..whole.len() {
                if let Err(error) = taken(&whole[..at]) {
                    assert_eq!(
                        error.kind(),
                        std::io::ErrorKind::UnexpectedEof,
                        "cut at {at}"
                    );
                }
            }
            assert!(
                !cuts_taken_whole(&whole, to_the_connection_s_end).is_empty(),
                "the breaker takes a cut answer whole"
            );
        }
        // Cut at the end of the list's first line: a shorter list, but no
        // answer.
        let whole = given(&[LISTED]);
        let first_line = LISTED
            .iter()
            .position(|&byte| byte == b'\n')
            .expect("a line")
            + 1;
        let at_a_line_s_end = "given\n".len() + format!("{}\n", LISTED.len()).len() + first_line;
        assert!(taken(&whole[..at_a_line_s_end]).is_err());
        assert!(to_the_connection_s_end(&whole[..at_a_line_s_end]).is_ok());
        // A length's line that is none, or longer than any: refused as no
        // frame.
        for wrong in [
            &b"given\nx\n"[..],
            b"given\n\xff\n",
            b"given\n100000\n",
            b"given\n0001\n",
        ] {
            let error = taken(wrong).expect_err("no frame");
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{wrong:?}");
        }
    }

    /// Verifies: REQ-BACKUP-222. Technique: boundary. Oracle: specification
    /// -- nothing is written before the first byte, so that a refusal can
    /// still stand in its place.
    #[test]
    fn nothing_of_an_answer_is_written_before_its_first_byte() {
        let mut giving = Giving::new(Vec::new());
        giving.write_all(b"").expect("nothing");
        assert_eq!(giving.write(b"").expect("nothing"), 0);
        giving.flush().expect("flushed");
        assert!(!giving.begun());
        giving.write_all(b"x").expect("written");
        assert!(giving.begun());
        assert_eq!(giving.end().expect("ended"), b"given\n1\nx0\n");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-BACKUP-222. Technique: property. Oracle: relation
        /// -- whatever is given, in whatever writes, is taken as it was.
        #[test]
        fn whatever_is_given_is_taken_as_it_was(
            parts in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..300), 0..8),
        ) {
            let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            let (line, body) = taken(&given(&parts)).expect("whole");
            prop_assert_eq!(line, "given\n");
            prop_assert_eq!(body, parts.concat());
        }
    }
}
