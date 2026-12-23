// SPDX-License-Identifier: Apache-2.0

//! The tests of the daemon's answers: each kind of claim asked of a
//! machine's state, the line an answer is said on, its evidence -- what was
//! asked, the raw answer and when -- and the programs the daemon talks to.

#![cfg(test)]

/// A machine of its own hardware, which says nothing of a host: what every
/// answer of these tests was asked on but where a host's take is the point.
const OWN: crate::taken::Hosted = crate::taken::Hosted::OwnHardware;

/// Requirement: REQ-TEST-894 -- what the host took is said first in every
/// failed or unjudged answer of a virtual machine's, outside any cut, and
/// of no answer that passed. Technique: partition by verdict -- failed, a
/// comparison that does not hold, not judged, held, measured, elsewhere --
/// with the longest reason a command may say. Oracle: the specification (docs/boot/testd.md, "What it
/// says"): the one form first, the reason after it whole, the two values on
/// the line.
#[test]
fn what_the_host_took_stands_first_in_a_failed_answer_and_nowhere_else() {
    use atomos_test_answer::{Answer as Line, Speaker, Taken};

    use super::{Answer, value};
    use crate::taken::Hosted;
    let taken = Taken {
        steal: 1200,
        unaccounted: 25_100,
    };
    let hosted = Hosted::Took(taken);
    let claim = atomos_test_world::claim::read("a:b\t4\tx:1\tcommand-succeeds\tfalse\n")
        .0
        .remove(0);
    let took = std::time::Duration::ZERO;
    let long = "the base stalled; ".repeat(2000);
    let read = |answer: &Answer| {
        Line::read(&answer.line(Speaker::Machine, &claim, (None, took, 1), &hosted))
            .expect("an answer line")
    };
    let failed = read(&Answer::Failed(long.clone()));
    assert_eq!(failed.reason, format!("{}; {long}", taken.said()));
    assert_eq!(failed.taken, Some(taken));
    let unheld = read(&Answer::compared(
        false,
        "it holds 1".to_owned(),
        "0".to_owned(),
        "1".to_owned(),
    ));
    assert_eq!(unheld.reason, taken.before("it holds 1"));
    assert_eq!(unheld.taken, Some(taken));
    // Not judged is not passed either: its host is said as a failure's is.
    let unjudged = read(&Answer::Unjudged("an attack outlived its kill".to_owned()));
    assert_eq!(
        (unjudged.reason, unjudged.taken),
        (taken.before("an attack outlived its kill"), Some(taken))
    );
    for held in [
        Answer::Ok(value("gw")),
        Answer::Measured("1 ms".to_owned()),
        Answer::elsewhere("the prober's"),
        Answer::Unbuilt("later".to_owned()),
    ] {
        let line = read(&held);
        assert_eq!(
            (line.reason.as_str(), line.taken),
            (held.detail(), None),
            "{held:?}"
        );
    }
    // A machine whose host's take could not be read says so first.
    let unread = Hosted::Unread("no /proc/stat".to_owned());
    let line = Line::read(&Answer::Failed("why".to_owned()).line(
        Speaker::Machine,
        &claim,
        (None, took, 1),
        &unread,
    ))
    .expect("an answer line");
    assert_eq!(
        (line.reason.as_str(), line.taken),
        (
            "what the machine's host took could not be read: no /proc/stat; why",
            None
        )
    );
}

#[test]
fn a_program_talked_to_hears_and_answers_a_line_at_a_time_and_says_how_it_ended() {
    use std::io::{BufRead, Read, Write};
    let mut cat = super::talk_to(&["cat"]).expect("cat started");
    assert!(cat.id() > 0);
    assert_eq!(cat.ended(), None);
    let mut input = cat.input().expect("its standard input");
    let mut output = std::io::BufReader::new(cat.output().expect("its standard output"));
    // Each pipe taken once.
    assert!(cat.input().is_none() && cat.output().is_none());
    let mut errors = cat.errors().expect("its standard error");
    assert!(cat.errors().is_none());
    writeln!(input, "many").expect("told");
    input.flush().expect("told at once");
    let mut line = String::new();
    output.read_line(&mut line).expect("answered");
    assert_eq!(line, "many\n");
    // Its input ended, it ends, and says how.
    drop(input);
    line.clear();
    assert_eq!(output.read_line(&mut line).expect("its end"), 0);
    let until = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
    let ended = loop {
        if let Some(ended) = cat.ended() {
            break ended;
        }
        assert!(std::time::Instant::now() < until, "cat did not end");
        std::thread::yield_now();
    };
    assert_eq!(ended, "exit status: 0");
    let mut complained = String::new();
    errors.read_to_string(&mut complained).expect("read");
    assert_eq!(complained, "");
    // What a program that failed complained of, read once it ended.
    let mut cat = super::talk_to(&["cat", "/nonexistent"]).expect("cat started");
    let mut output = cat.output().expect("its standard output");
    let mut printed = String::new();
    output.read_to_string(&mut printed).expect("its end");
    let mut complained = String::new();
    cat.errors()
        .expect("its standard error")
        .read_to_string(&mut complained)
        .expect("read");
    // Its words are its locale's.
    assert_eq!(printed, "");
    assert!(
        complained.starts_with("cat: /nonexistent: ") && complained.ends_with('\n'),
        "{complained}"
    );
}

/// Requirement: roadmap M4.283 -- what a claim's answer has the daemon say
/// on its line besides the answer, a provoking claim's `TESTD excused`
/// line, reaches whoever holds the line's transcript, once and in the
/// order it was told, from the asking it was told in. Technique: scenario
/// -- two lines told, handed on, and handed on again. Oracle: the lines as
/// told.
#[test]
fn the_lines_an_asking_is_told_are_handed_on_once_in_their_order() {
    let asking = super::Asking::default();
    asking.tell("TESTD excused a:first");
    asking.tell("TESTD excused b:second");
    assert_eq!(
        asking.told(),
        ["TESTD excused a:first", "TESTD excused b:second"]
    );
    assert_eq!(asking.told(), Vec::<String>::new());
    let said = std::cell::RefCell::new(Vec::new());
    let claim = crate::program::tests::claimed("system:root", "path-is", &["/", "directory"]);
    let answer = super::about_saying(&claim, &|line: &str| {
        said.borrow_mut().push(line.to_owned());
    });
    assert_eq!(answer, super::about(&claim));
    assert_eq!(said.into_inner(), Vec::<String>::new());
}

#[test]
fn a_list_beneath_a_file_or_a_program_that_is_not_there_says_why() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-answer-unreadable-")
        .tempdir()
        .expect("a directory of the test's own");
    let file = temporary.path().join("file");
    std::fs::write(&file, "x").expect("written");
    let beneath = format!("{}/x", file.display());
    let Err(Answer::Failed(why)) = super::acl_of(&beneath) else {
        panic!("a list beneath a file was read");
    };
    assert!(
        why.starts_with(&format!("{beneath}'s access control list cannot be read: "))
            && why.ends_with("(os error 20)"),
        "{why}"
    );
    let nowhere = temporary.path().join("nowhere");
    let program = nowhere.to_str().expect("UTF-8");
    let Err(why) = super::start(&[program]) else {
        panic!("a program that is not there was started");
    };
    assert!(
        why.starts_with(&format!("{program} could not be started: "))
            && why.ends_with("(os error 2)"),
        "{why}"
    );
    let Err(why) = super::talk_to(&[program]) else {
        panic!("a program that is not there was started");
    };
    assert!(
        why.starts_with(&format!("{program} could not be started: "))
            && why.ends_with("(os error 2)"),
        "{why}"
    );
}

#[test]
fn an_access_control_list_is_read_as_getfacl_writes_it() {
    let acl = |entries: &[(u16, u16, u32)]| {
        let mut value = 2u32.to_le_bytes().to_vec();
        for (tag, bits, id) in entries {
            value.extend(tag.to_le_bytes());
            value.extend(bits.to_le_bytes());
            value.extend(id.to_le_bytes());
        }
        value
    };
    let any = u32::MAX;
    assert_eq!(
        super::entries(&acl(&[
            (1, 7, any),
            (2, 6, 4243),
            (4, 5, any),
            (8, 5, 4242),
            (0x10, 5, any),
            (0x20, 0, any)
        ])),
        Some(
            [
                "user::rwx",
                "user:4243:rw-",
                "group::r-x",
                "group:4242:r-x",
                "mask::r-x",
                "other::---"
            ]
            .map(str::to_owned)
            .to_vec()
        )
    );
    assert_eq!(super::entries(b"\x01\0\0\0"), None, "another version");
    assert_eq!(super::entries(&[2, 0, 0, 0, 1]), None, "not whole entries");
    assert_eq!(super::entries(&acl(&[(0x40, 7, any)])), None, "no such tag");
}

/// Verifies: REQ-SEC-3. Technique: example. Oracle: specification --
/// the daemon asks the machine's own shadow file.
#[test]
fn a_locked_password_is_asked_of_the_machine_s_own_shadow_file() {
    // Read by root, it holds no entry of the name: another answer; by
    // anybody else the system refuses the read: a refusal
    // (M3.226).
    let denied = std::fs::read("/etc/shadow")
        .is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied);
    let answer = about(&claim("password-locked", &["atomos-no-such-account"]));
    let ((false, Answer::Failed(why)) | (true, Answer::Refused(why))) = (denied, &answer) else {
        panic!("no account of that name is on this machine: {answer:?}");
    };
    assert!(why.starts_with("/etc/shadow "), "{why}");
}

/// Verifies: M4.332. Technique: example. Oracle: specification -- the
/// daemon asks the request of the machine's own efivarfs, whichever answer
/// the machine the test runs on gives.
#[test]
fn the_memory_overwrite_request_is_asked_of_the_machine_s_own_efivarfs() {
    let request = atomos_uefi_variables::Variables::at(atomos_uefi_variables::EFIVARS)
        .file(&atomos_uefi_variables::Variable::MEMORY_OVERWRITE_REQUEST);
    let request = request.display().to_string();
    match about(&claim("memory-overwrite-requested", &[])) {
        Answer::Ok(_) => {}
        Answer::Elsewhere(why) => assert!(why.contains(&request), "{why}"),
        Answer::Failed(why) => assert!(
            why.starts_with("the request is ")
                || why.starts_with(&request)
                || why.starts_with("the request cannot be read: "),
            "{why}"
        ),
        other => panic!("not the request's answer: {other:?}"),
    }
}

/// Technique: example. Oracle: specification -- a mount-option claim is
/// answered by the machine's own mount table (roadmap M22.683).
#[test]
fn a_mount_option_is_asked_of_the_machine_s_own_mount_table() {
    let Answer::Failed(why) = about(&claim("mount-option", &["/", "atomos-no-such-type", "rw"]))
    else {
        panic!("no file system of that type is mounted on this machine");
    };
    assert_eq!(why, "no atomos-no-such-type file system is seen at /");
}

/// Verifies: REQ-STORAGE-350. Technique: partition. Oracle: specification.
/// The machine's table of mounts is answered by its kind's own reader: a
/// table whose one row holds for no mount of this machine's names each
/// mount it holds nothing for.
#[test]
fn the_machine_s_table_of_mounts_is_asked_of_the_machine_s_own_mounts() {
    let Answer::Failed(why) = about(&claim(
        "mounts-held",
        &["/atomos-no-such-place", "at", "-", "-"],
    )) else {
        panic!("no mount of this machine's is at that place");
    };
    assert!(why.contains("no row of the table holds for it"), "{why}");
}

/// Verifies: REQ-TEST-860. Technique: partition. Oracle: specification.
/// A pool's service claimed is answered by its kind's own reader: a pool
/// this machine has not imported is said so, and the service is never
/// started.
#[test]
fn a_pool_service_of_a_pool_not_imported_is_said_and_never_started() {
    let Answer::Failed(why) = about(&claim(
        "pool-service-runs",
        &["atomos-no-such-pool", "atomos-no-such.service"],
    )) else {
        panic!("no pool of that name is on this machine");
    };
    assert!(
        why.contains("atomos-no-such-pool")
            && why.contains("so atomos-no-such.service was not started: "),
        "{why}"
    );
}

/// Verifies: M4.9. Technique: example. Oracle: specification -- a
/// `profile-enforced` claim is answered by the kernel's own list of its
/// `AppArmor` profiles, whatever this machine's holds.
#[test]
fn a_profile_enforced_claim_is_asked_of_the_kernel_s_list() {
    let answer = about(&claim("profile-enforced", &["atomos-no-such-profile"]));
    assert!(
        matches!(&answer, Answer::Failed(why)
            if why.starts_with("/sys/kernel/security/apparmor/profiles was not read: ")
                || why.starts_with("the kernel's policy holds no profile named atomos-no-such-profile")),
        "{answer:?}"
    );
}

#[test]
fn a_path_without_an_access_control_list_holds_no_entry() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-testd-acl-")
        .tempdir()
        .expect("a directory of the test's own");
    let path = temporary.path().join("file");
    std::fs::write(&path, "x").expect("written");
    let path_said = path.display().to_string();
    let Answer::Failed(why) = about(&claim("file-acl", &[&path_said, "group:adm:r-x"])) else {
        panic!("a file without an access control list holds no entry of one");
    };
    assert!(why.ends_with("has no access control list"), "{why}");
    let _ = std::fs::remove_file(&path);
    let Answer::Failed(why) = about(&claim("file-acl", &[&path_said, "group:adm:r-x"])) else {
        panic!("a path that is not there holds nothing");
    };
    assert!(why.ends_with("is not there"), "{why}");
}

use atomos_accounts::Database;
use atomos_test_world::claim::Claim;
use proptest::prelude::{Just, Strategy as _, prop_assert_eq, proptest};

use super::{
    Answer, Asking, Failing, Listed, Outcome, Owner, Said, about, content, in_walking_order,
    name_among, shorten, value,
};

#[test]
fn an_id_is_named_by_the_first_entry_of_its_database_that_has_it() {
    let passwd = "root:x:0:0:root:/root:/bin/sh\n+::::::\nwww-data:x:33:33::/var/www:/bin/sh\nweb:x:33:33::/:/bin/sh\n";
    assert_eq!(
        name_among(Database::Passwd, passwd, 33).as_deref(),
        Some("www-data")
    );
    assert_eq!(name_among(Database::Passwd, passwd, 34), None);
    let group = "root:x:0:\nwww-data:x:33:\n";
    assert_eq!(
        name_among(Database::Group, group, 33).as_deref(),
        Some("www-data")
    );
    assert_eq!(
        name_among(Database::Group, passwd, 0),
        None,
        "a passwd line is no group"
    );
}

#[test]
fn an_owner_is_judged_by_its_number_or_the_name_the_database_gives_it() {
    let owner = Owner {
        id: 33,
        path: "/srv/www",
        relation: "owned by",
    };
    let passwd = "root:x:0:0:root:/root:/bin/sh\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n";
    let judged = |contents, wanted| owner.judged(Database::Passwd, contents, wanted);
    assert_eq!(judged(None, "33"), Answer::Ok(value("33")));
    assert_eq!(
        judged(None, "34"),
        Answer::Failed("/srv/www is owned by 33, not 34".to_owned())
    );
    assert_eq!(
        judged(Some(passwd), "www-data"),
        Answer::Ok(value("www-data (33)"))
    );
    assert_eq!(
        judged(Some(passwd), "root"),
        Answer::Failed("/srv/www is owned by \"www-data\", not \"root\"".to_owned())
    );
    assert_eq!(
        judged(Some("root:x:0:0:root:/root:/bin/sh\n"), "www-data"),
        Answer::Failed(
            "/srv/www is owned by 33, not \"www-data\": /etc/passwd does not name 33".to_owned()
        )
    );
    assert_eq!(
        judged(None, "www-data"),
        Answer::Failed("/etc/passwd is not readable, so \"www-data\" is a guess".to_owned())
    );
}

/// A claim of this kind, with these fields.
fn claim(kind: &str, fields: &[&str]) -> Claim {
    Claim {
        origin: "field:1".to_owned(),
        ..crate::program::tests::claimed("area:facet", kind, fields)
    }
}

/// A directory of one test's own, or a file in one, gone when the test
/// is.
struct Scratch {
    directory: atomos_testkit::shallow::Directory,
    path: String,
}

impl std::ops::Deref for Scratch {
    type Target = str;

    fn deref(&self) -> &str {
        &self.path
    }
}

fn directory(name: &str) -> Scratch {
    // In /tmp itself (§5d rule 31): an answer says a path whole, and a
    // report line is cut at its width.
    let directory = atomos_testkit::shallow::read_back(&format!("testd-{name}"))
        .expect("a directory of the test's own");
    Scratch {
        path: directory.place().to_string_lossy().into_owned(),
        directory,
    }
}

/// A file called `name`, with these contents, in a directory of its own.
fn file(name: &str, contents: &str) -> Scratch {
    let mut scratch = directory(name);
    let path = scratch.directory.place().join(name);
    std::fs::write(&path, contents).expect("a writable temporary directory");
    scratch.path = path.to_string_lossy().into_owned();
    scratch
}

/// Verifies: a claim of the isolation leak with fields it does not take is
/// no claim: refused where its line is read, before the machine is asked
/// anything. Technique: error guessing. Oracle: the wire's two fields, the
/// network and its provider's address.
#[test]
fn a_claim_of_the_isolation_leak_takes_a_network_and_its_provider_s_address() {
    let Err(why) = crate::program::tests::read("area:facet", "isolation-leak-said", &["lan"])
    else {
        panic!("one field taken for two");
    };
    assert!(why.contains("isolation-leak-said"), "{why}");
}

/// Verifies: a claim of a name asked anew reaches its own answer, which
/// refuses a name it cannot ask before it asks the resolver anything.
/// Technique: error guessing. Oracle: DNS's one reader of a name, which
/// refuses an empty label.
#[test]
fn a_claim_of_a_name_asked_anew_is_answered_by_its_own_module() {
    let Answer::Failed(why) = about(&claim("answers-anew", &["a..example", "192.0.2.7"])) else {
        panic!("a name with an empty label asked");
    };
    assert!(why.contains("\"a..example\" is no name to ask"), "{why}");
}

/// Verifies: a claim of a run's watchdog reaches its own answer, which
/// refuses a time that is no number before it asks the machine anything.
/// Technique: error guessing. Oracle: the wire's two fields, the unit and
/// the microseconds.
#[test]
fn a_run_s_watchdog_time_that_is_no_number_is_refused_at_its_field() {
    let Err(why) = crate::program::tests::read("a:b", "run-watched", &["a.service", "soon"]) else {
        panic!("`soon` is no number of microseconds");
    };
    assert!(why.contains("a number of microseconds"), "{why}");
}

/// Verifies: REQ-BOOT-271. Technique: error guessing. Oracle: the
/// wire's fields, docs/boot/testd.md -- a claim of a slice's units reaches
/// its own answer, which refuses a controller that is no name before it
/// starts or asks anything.
#[test]
fn a_claim_of_a_slice_s_units_is_answered_by_its_own_module() {
    assert_eq!(
        about(&claim(
            "slice-units-hold",
            &[
                "workload.slice",
                "c/pu",
                "CPUWeight",
                "100",
                "cpu.weight",
                "-"
            ]
        )),
        Answer::Failed("`c/pu` is no controller".to_owned())
    );
}

#[test]
fn a_path_is_asked_of_the_filesystem_and_can_fail() {
    // What `test -e` could not do: the claim fails when the path is not
    // there, and when it is there as the wrong kind of thing.
    let path = file("path-is", "x");
    let folder = directory("path-is-a-directory");
    assert_eq!(
        about(&claim("path-is", &[&path, "anything"])),
        Answer::Ok(value("file"))
    );
    assert_eq!(
        about(&claim("path-is", &[&path, "file"])),
        Answer::Ok(value("file"))
    );
    assert_eq!(
        about(&claim("path-is", &[&folder, "directory"])),
        Answer::Ok(value("directory"))
    );

    let Answer::Failed(why) = about(&claim("path-is", &[&path, "directory"])) else {
        panic!("a file is not a directory");
    };
    assert!(why.contains("is not a directory"), "{why}");
    let Answer::Failed(why) = about(&claim("path-is", &["/nonexistent/x", "anything"])) else {
        panic!("nothing is not something");
    };
    assert!(why.contains("is not there"), "{why}");
    assert!(
        crate::program::tests::read("area:facet", "path-is", &[&path, "socket"]).is_err(),
        "a kind of path this daemon does not know is no claim"
    );
}

/// Verifies: M0.268 (a passing claim keeps its evidence), `path-is`.
/// Technique: equivalence partitions of what is at a path beside a file and
/// a directory -- a symbolic link, asked of itself and not of what it points
/// at, a character device, and a socket. Oracle: lstat(2)'s file types, said as
/// `path-is` names them: the raw answer of a claim that held.
#[test]
fn anything_at_a_path_is_said_as_the_kind_of_file_it_is() {
    let target = file("path-is-a-link-target", "x");
    let folder = directory("path-is-a-link");
    let link = format!("{}/link", &*folder);
    std::os::unix::fs::symlink(&*target, &link).expect("a symbolic link");
    assert_eq!(
        about(&claim("path-is", &[&link, "anything"])),
        Answer::Ok(value("symbolic link"))
    );
    assert_eq!(
        about(&claim("path-is", &["/dev/null", "anything"])),
        Answer::Ok(value("character device"))
    );
    // A socket is none of the kinds `path-is` asks for by name.
    let socket = format!("{}/socket", &*folder);
    let _listening = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
    assert_eq!(
        about(&claim("path-is", &[&socket, "anything"])),
        Answer::Ok(value("another kind of file"))
    );
}

/// Verifies: M19.76 (`storage:zfs_device_kind`), `path-is`. Technique:
/// equivalence partitions of what is at a path asked to be a character
/// device -- a character device, a file and a directory. Oracle: lstat(2)'s
/// file types: `/dev/null` is the kernel's character device on every
/// Linux, a file and a directory are not one.
#[test]
fn a_character_device_is_asked_as_one_and_nothing_else_is() {
    assert_eq!(
        about(&claim("path-is", &["/dev/null", "character-device"])),
        Answer::Ok(value("character device"))
    );
    let path = file("path-is-no-device", "x");
    let Answer::Failed(why) = about(&claim("path-is", &[&path, "character-device"])) else {
        panic!("a file is not a character device");
    };
    assert!(why.contains("is not a character-device"), "{why}");
    let folder = directory("path-is-no-device-either");
    assert!(
        matches!(
            about(&claim("path-is", &[&folder, "character-device"])),
            Answer::Failed(_)
        ),
        "a directory is not a character device"
    );
}

/// Verifies: `file-equals` (docs/boot/testd.md, its row). Technique: fault
/// injection -- a path that is not there. Oracle: the claim said the file
/// would be there: a failed claim, said as not there, as `file-contains`
/// says it, and no error.
#[test]
fn a_file_that_is_not_there_equals_nothing() {
    assert_eq!(
        about(&claim(
            "file-equals",
            &["/nonexistent/atomos/hostname", "gw01"]
        )),
        Answer::Failed("/nonexistent/atomos/hostname is not there".to_owned())
    );
}

#[test]
fn a_desktop_session_s_claim_is_answered_by_what_the_desktop_reads() {
    // Asked here as every claim is: a page of the manual that is not
    // there fails, said as the desktop's own answer says it.
    assert_eq!(
        about(&claim(
            "manual-page",
            &["/nonexistent/atomos/html/desktop/calculator.html"]
        )),
        Answer::Failed("/nonexistent/atomos/html/desktop/calculator.html is not there".into())
    );
}

#[test]
fn a_disc_claim_is_answered_by_the_disc_s_mount() {
    // Asked here as every claim is: the disc's own answer, never a kind
    // this daemon does not know -- under a directory nothing can be
    // written to, so that nothing is mounted, whoever runs the test.
    let Answer::Failed(why) = about(&claim("udf-read-only", &["/proc/nowhere"])) else {
        panic!("written nowhere");
    };
    assert!(why.contains("disc.iso could not be written"), "{why}");
}

/// Requirement: STD-STRUCT-27 -- what a start wrote is asked as every
/// claim is, by its own answer, never a kind this daemon does not know.
/// Technique: one representative, held to the kind's own answer of
/// the same host. Oracle: docs/boot/testd.md (`writes-declared`).
#[test]
fn what_a_start_wrote_is_answered_by_its_own_kind() {
    // Whatever this host holds at the record's place: the same answer.
    assert_eq!(
        about(&claim("writes-declared", &["/etc/machine-id"])),
        crate::written::about(&["/etc/machine-id".to_owned()])
    );
}

/// Requirement M3.150 (`journal`): a journal's claim with fields the
/// line format does not have (docs/boot/testd.md) is no claim -- refused
/// where the line is read, so that no journal is read, whoever runs the
/// test.
#[test]
fn a_journal_claim_with_fields_the_format_does_not_have_is_refused() {
    for kind in ["journal", "journal-not"] {
        assert!(
            crate::program::tests::read("area:facet", kind, &["u.service"]).is_err(),
            "{kind}"
        );
    }
}

/// Requirement M4.97 (`nothing-refused`): asked as every claim is, by
/// the daemon's own reader of the kernel's records -- on the host the
/// test runs on, whatever its journal holds: an answer of the kind's
/// own, never one of a kind this daemon does not understand.
#[test]
fn a_claim_that_no_enforcer_refused_anything_is_answered_by_the_daemon_s_own_reader() {
    let answer = about(&claim("nothing-refused", &[]));
    assert!(
        !answer.detail().contains("this daemon does not understand"),
        "{answer:?}"
    );
    // With a field it does not take, it is no claim.
    assert!(crate::program::tests::read("area:facet", "nothing-refused", &["x"]).is_err());
}

#[test]
fn a_file_that_says_what_the_claim_said_it_would() {
    let path = file("contains", "one\ntwo\nthree\n");
    // A file's contents by their length and digest alone; a value it
    // equals whole.
    assert_eq!(
        about(&claim("file-contains", &[&path, "two"])),
        Answer::Ok(content("one\ntwo\nthree\n"))
    );
    assert_eq!(
        about(&claim("file-equals", &[&path, "one\ntwo\nthree"])),
        Answer::Ok(value("one\ntwo\nthree"))
    );
}

#[test]
fn a_file_that_says_something_else_says_what() {
    let path = file("other", "nothing like it\n");
    let Answer::Failed(why) = about(&claim("file-contains", &["/nonexistent", "x"])) else {
        panic!("a file that is not there is a failed claim, not an error");
    };
    assert!(why.contains("is not there"), "{why}");

    // Technique: partition (a file that holds another value). Oracle:
    // the specification's value table -- the contents expected and the
    // contents found, trimmed, apart from why.
    let answer = about(&claim("file-equals", &[&path, "something"]));
    assert_eq!(
        answer,
        Answer::compared(
            false,
            format!("{} holds \"nothing like it\"", &*path),
            "something".to_owned(),
            "nothing like it".to_owned()
        ),
        "and says what it does hold"
    );
    assert_eq!(answer.word(), "failed");
    assert!(answer.fails() && !answer.holds());
    assert_eq!(answer.values(), Some(("something", "nothing like it")));
}

#[test]
fn room_is_compared_with_its_bound_and_said_with_both_values_where_it_fails() {
    // Technique: boundary -- nought and the most bytes there are, on
    // each side of the bound -- and partition of the fields that are no
    // claim. Oracle: the specification: `MemAvailable` in kibibytes,
    // `statvfs(3)`'s available fragments, `at-least` holding at the bytes
    // or more and `less-than` below them; a failure says both values.
    let scratch = directory("room");
    let directory: &str = &scratch;
    let most = u64::MAX.to_string();
    for (kind, fields) in [
        ("memory-available", vec!["0", "at-least"]),
        ("space-available", vec![directory, "0", "at-least"]),
        ("memory-available", vec![most.as_str(), "less-than"]),
    ] {
        // Its raw answer is the bytes found, in decimal digits alone:
        // the number varies, its form does not.
        let answer = about(&claim(kind, &fields));
        let Answer::Ok(Said::Whole(ref bytes)) = answer else {
            panic!("{kind} {fields:?}: {answer:?}");
        };
        assert!(
            !bytes.is_empty()
                && bytes.bytes().all(|byte| byte.is_ascii_digit())
                && (bytes == "0" || !bytes.starts_with('0')),
            "{kind} {fields:?}: {bytes:?}"
        );
    }
    for (kind, fields, expected) in [
        (
            "memory-available",
            vec![most.as_str(), "at-least"],
            format!("at least {most}"),
        ),
        (
            "space-available",
            vec![directory, most.as_str(), "at-least"],
            format!("at least {most}"),
        ),
        (
            "memory-available",
            vec!["0", "less-than"],
            "less than 0".to_owned(),
        ),
    ] {
        let answer = about(&claim(kind, &fields));
        let (said, found) = answer.values().expect("compared");
        assert_eq!(said, expected);
        assert!(found.parse::<u64>().is_ok(), "{found}");
        assert!(answer.fails(), "{answer:?}");
        assert!(answer.detail().ends_with(&format!("bytes, not {expected}")));
    }
    // No bytes, or no bound: no claim, refused where its line is read.
    for fields in [["many", "at-least"], ["1", "at-most"]] {
        assert!(
            crate::program::tests::read("area:facet", "memory-available", &fields).is_err(),
            "{fields:?}"
        );
    }
    let Answer::Failed(why) = about(&claim(
        "space-available",
        &["/nonexistent/x", "1", "at-least"],
    )) else {
        panic!("a path that is not there is no room");
    };
    assert!(why.starts_with("/nonexistent/x: "), "{why}");
}

#[test]
fn a_claim_about_the_arc_is_answered_by_its_own_module() {
    // Oracle: docs/boot/testd.md's `arc-limits`, one share from 1 to 100.
    assert_eq!(
        about(&claim("arc-limits", &["0"])),
        Answer::Failed("0 is no share from 1 to 100".to_owned())
    );
}

#[test]
fn the_memory_available_is_read_in_bytes_from_the_kernel_s_kibibytes() {
    // Technique: partition of what /proc/meminfo may say -- a size, no
    // such line, a count, a line the kernel does not write -- and of a
    // file not there. Oracle: proc_meminfo(5): `MemAvailable:` and a
    // number of kibibytes, `kB`; each refusal names the file and why.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-answer-meminfo-")
        .tempdir()
        .expect("a directory of the test's own");
    let meminfo = temporary.path().join("meminfo");
    let shown = meminfo.display().to_string();
    std::fs::write(&meminfo, "MemTotal:  8 kB\nMemAvailable:    2048 kB\n").expect("written");
    assert_eq!(super::available_memory(&meminfo), Ok(2_097_152));
    for (written, why) in [
        (
            "MemTotal: 8 kB\n",
            format!("{shown} says no MemAvailable in kB"),
        ),
        (
            "MemAvailable: 2048\n",
            format!("{shown} says no MemAvailable in kB"),
        ),
        (
            "MemTotal: 8 kB\nMemAvailable: many kB\n",
            format!(
                "{shown}: line 2 is not a name, a colon and an amount as the kernel writes one"
            ),
        ),
    ] {
        std::fs::write(&meminfo, written).expect("written");
        assert_eq!(super::available_memory(&meminfo), Err(why), "{written}");
    }
    let gone = temporary.path().join("gone");
    let Err(why) = super::available_memory(&gone) else {
        panic!("a file not there says no memory");
    };
    assert!(why.starts_with(&format!("{}: ", gone.display())), "{why}");
}

#[test]
fn each_answer_is_said_on_the_line_the_specification_reads_with_its_values() {
    // Technique: partition -- each speaker, a bare answer and a compared
    // one. Oracle: the specification's answer line, read by its one
    // definition (atomos_test_answer).
    use atomos_test_answer::{Answer as Line, Speaker, Verdict};
    let claim = claim("file-equals", &["/etc/hostname", "gw01"]);
    let took = std::time::Duration::from_millis(7);
    let compared = Answer::compared(
        false,
        "it holds gw02".to_owned(),
        "gw01".to_owned(),
        "gw02".to_owned(),
    );
    let read = Line::read(&compared.line(
        Speaker::Machine,
        &claim,
        (None, took, 1_798_134_594_000),
        &OWN,
    ))
    .expect("an answer line");
    assert_eq!(
        read,
        Line {
            reason: "it holds gw02".to_owned(),
            took: Some(7),
            expected: Some("gw01".to_owned()),
            found: Some("gw02".to_owned()),
            kind: Some("file-equals".to_owned()),
            asked: Some(Said::Whole("/etc/hostname\tgw01".to_owned())),
            at: Some(1_798_134_594_000),
            outcome: Some(Outcome::Otherwise),
            ..Line::new(Speaker::Machine, Verdict::Failed, "area:facet", "field:1")
        }
    );
    let bare = Line::read(&Answer::Ok(value("gw01")).line(
        Speaker::Prober,
        &claim,
        (Some("lan"), took, 1_798_134_594_000),
        &OWN,
    ))
    .expect("an answer line");
    assert_eq!(
        (
            bare.verdict,
            bare.from.as_deref(),
            bare.reason.as_str(),
            bare.found
        ),
        (Verdict::Ok, Some("lan"), "", None)
    );
    // Each way of failing said on its line, and none where it held
    // (M3.226).
    assert_eq!(bare.outcome, None);
    for (failed, outcome) in [
        (Answer::Failed("why".to_owned()), Outcome::Otherwise),
        (Answer::Refused("why".to_owned()), Outcome::Refused),
        (Answer::Silent("why".to_owned()), Outcome::Silent),
        (Answer::Stopped("why".to_owned()), Outcome::Stopped),
    ] {
        let read = Line::read(&failed.line(
            Speaker::Prober,
            &claim,
            (None, took, 1_798_134_594_000),
            &OWN,
        ))
        .expect("an answer line");
        assert_eq!(
            (read.verdict, read.outcome, read.reason.as_str()),
            (Verdict::Failed, Some(outcome), "why")
        );
    }
    for (answer, verdict) in [
        (Answer::elsewhere("the prober"), Verdict::Elsewhere),
        (Answer::Unbuilt("later".to_owned()), Verdict::Unbuilt),
        (Answer::Unjudged("not made".to_owned()), Verdict::Unjudged),
        (Answer::Measured("3 ms".to_owned()), Verdict::Ok),
        (
            Answer::compared(
                true,
                "in 3 ms".to_owned(),
                "within 5 ms".to_owned(),
                "3 ms".to_owned(),
            ),
            Verdict::Ok,
        ),
    ] {
        let line = Line::read(&answer.line(
            Speaker::Machine,
            &claim,
            (None, took, 1_798_134_594_000),
            &OWN,
        ))
        .expect("an answer line");
        assert_eq!(line.verdict, verdict, "{answer:?}");
        assert_eq!(line.reason, answer.detail());
    }
}

#[test]
fn a_very_long_value_is_cut_rather_than_printed_whole() {
    let path = file("long", &"x".repeat(500));
    let answer = about(&claim("file-equals", &[&path, "short"]));
    let (why, (_, found)) = (answer.detail(), answer.values().expect("compared"));
    assert!(why.len() < 200, "a report line is a line: {}", why.len());
    assert!(why.contains('…'), "{why}");
    assert_eq!(
        found,
        shorten(&"x".repeat(500)),
        "the value found is cut as well"
    );
    assert_eq!(shorten("short"), "short", "and a short one is untouched");
}

#[test]
fn what_a_command_says_and_what_it_does_not() {
    assert_eq!(
        about(&claim("command-contains", &["atomos", "echo", "atomos"])),
        Answer::Ok(content("atomos\n"))
    );
    assert_eq!(
        about(&claim("command-excludes", &["nowhere", "echo", "atomos"])),
        Answer::Ok(content("atomos\n"))
    );

    let Answer::Failed(why) = about(&claim("command-contains", &["missing", "echo", "x"])) else {
        panic!("the output does not contain it");
    };
    assert!(
        why.contains("echo x"),
        "the command is in the message: {why}"
    );
}

#[test]
fn a_command_that_failed_says_nothing_about_what_it_did_not_print() {
    // A command that fails prints its error, and the error has no
    // `secret` in it: excluded, it would have passed.
    let Answer::Failed(why) = about(&claim(
        "command-excludes",
        &["secret", "sh", "-c", "echo boom >&2; exit 3"],
    )) else {
        panic!("a command that failed answered nothing");
    };
    assert!(why.contains("exited with exit status: 3"), "{why}");
    assert_eq!(
        about(&claim(
            "command-excludes",
            &["secret", "echo", "nothing here"]
        )),
        Answer::Ok(content("nothing here\n"))
    );
}

/// Requirement: REQ-TEST-894 -- a command's output is said to 8 KiB, its
/// first half and its last, the bytes left out between them counted.
/// Technique: boundary -- at the bound, one past it, a character of
/// several bytes across either cut -- and a command's flood. Oracle: the
/// specification (docs/boot/testd.md, "What it says").
#[test]
fn a_flood_of_output_is_said_by_its_ends_and_the_bytes_left_out() {
    use super::{SAID_AT_MOST, complaint};
    let at = "a".repeat(SAID_AT_MOST);
    assert_eq!(complaint(&at), at, "at the bound, whole");
    let half = SAID_AT_MOST / 2;
    assert_eq!(
        complaint(&format!("{}b{}", "a".repeat(half), "c".repeat(half))),
        format!(
            "{} [1 bytes left out] {}",
            "a".repeat(half),
            "c".repeat(half)
        ),
        "one past it"
    );
    // A character of three bytes across each cut is left out whole.
    let across = format!(
        "{}\u{2026}{}\u{2026}{}",
        "a".repeat(half - 1),
        "b".repeat(9),
        "c".repeat(half - 1)
    );
    assert_eq!(
        complaint(&across),
        format!(
            "{} [15 bytes left out] {}",
            "a".repeat(half - 1),
            "c".repeat(half - 1)
        ),
    );
    let Answer::Failed(why) = about(&claim(
        "command-succeeds",
        &["sh", "-c", "head -c 100000 /dev/zero | tr '\\0' x; exit 1"],
    )) else {
        panic!("it did not succeed");
    };
    let said = why
        .strip_prefix("exited with exit status: 1: ")
        .and_then(|rest| rest.split_once("; the command: "))
        .map(|(said, _)| said)
        .expect("what it said");
    assert_eq!(
        said,
        format!(
            "{} [{} bytes left out] {}",
            "x".repeat(half),
            100_000 - SAID_AT_MOST,
            "x".repeat(half)
        )
    );
}

/// Requirement: REQ-BOOT-244 -- a claim's command is told by the daemon
/// whether its machine is a virtual one, the daemon's one judgement of it.
/// Technique: scenario. Oracle: the daemon's own judgement.
#[test]
fn every_command_is_told_whether_its_machine_is_a_virtual_one() {
    let told = crate::taken::Watch::machine().told();
    let script = format!("[ \"${}\" = {told} ]", crate::taken::HOSTED);
    assert_eq!(
        about(&claim("command-succeeds", &["sh", "-c", &script])),
        Answer::Ok(content(""))
    );
}

#[test]
fn a_yes_or_no_is_asked_by_how_the_command_ends() {
    assert_eq!(
        about(&claim("command-succeeds", &["true"])),
        Answer::Ok(content(""))
    );
    assert_eq!(
        about(&claim("attack", &["workload", "true"])),
        Answer::Ok(content(""))
    );
    assert!(about(&claim("attack", &["workload", "false"])).fails());
    let Answer::Failed(why) = about(&claim("command-succeeds", &["sh", "-c", "echo no; exit 1"]))
    else {
        panic!("it did not succeed");
    };
    assert!(why.contains("exited with") && why.contains("no"), "{why}");
    // Requirement: REQ-TEST-894. A long script and its own words at
    // length: the words first and whole -- the reason it gives, what tells
    // one failure from another -- and the script after them, cut.
    let script = format!(
        "{}; echo {} >&2; [ \"$(echo 1)\" -ge 2 ]",
        ": ".repeat(200),
        "why ".repeat(2000)
    );
    let Answer::Failed(why) = about(&claim("command-succeeds", &["sh", "-c", &script])) else {
        panic!("it did not succeed");
    };
    let (said, command) = why
        .strip_prefix("exited with exit status: 1: ")
        .and_then(|rest| rest.split_once("; the command: "))
        .expect("both");
    assert_eq!(said, "why ".repeat(2000).trim_end(), "the reason whole");
    assert_eq!(
        command,
        format!(
            "{}…",
            format!("sh -c {script}")
                .chars()
                .take(240)
                .collect::<String>()
        ),
        "the script cut"
    );
    // A command that said nothing: how it ended, and the command.
    assert_eq!(
        about(&claim("command-succeeds", &["false"])),
        Answer::Failed("exited with exit status: 1; the command: false".to_owned())
    );
    // What it said over several lines, said on the one line of the
    // daemon's answer.
    let Answer::Failed(why) = about(&claim(
        "command-succeeds",
        &[
            "sh",
            "-c",
            "printf 'Job failed.\\n\\n  the fetch was refused\\n' >&2; exit 1",
        ],
    )) else {
        panic!("it did not succeed");
    };
    assert!(
        why.starts_with(
            "exited with exit status: 1: Job failed.; the fetch was refused; the \
                         command: sh -c printf"
        ),
        "{why}"
    );
    assert!(matches!(
        about(&claim("command-succeeds", &["/nonexistent/program"])),
        Answer::Failed(_)
    ));
}

#[test]
fn a_command_that_cannot_be_run_is_a_failed_claim_and_says_so() {
    let Answer::Failed(why) = about(&claim("command-contains", &["x", "/nonexistent/program"]))
    else {
        panic!("a claim about a program that is not there is not a pass");
    };
    assert!(why.contains("could not be run"), "{why}");
}

#[test]
fn what_a_command_complained_of_is_no_answer() {
    // An error that names what was asked about -- a profile, an account --
    // is not the answer about it: a needle found there passed a claim
    // about something that was not there.
    let Answer::Failed(why) = about(&claim(
        "command-contains",
        &[
            "office",
            "sh",
            "-c",
            "echo 'no such profile office' >&2; exit 10",
        ],
    )) else {
        panic!("an error naming the needle is not an answer");
    };
    assert!(why.contains("matched"), "{why}");
    assert_eq!(
        about(&claim(
            "command-contains",
            &[
                "system",
                "sh",
                "-c",
                "echo 'id: system-x: no such user' >&2"
            ]
        )),
        Answer::Failed(
            "nothing in the output matched \"system\": id: system-x: no such user; the \
                 command: sh -c echo 'id: system-x: no such user' >&2"
                .to_owned()
        ),
        "even where the command itself ends well"
    );
}

#[test]
fn a_refusal_is_answered_by_what_the_command_complained_of() {
    // The bus refuses a caller as `busctl` says it: on its standard
    // error, and with a status that is not 0.
    assert_eq!(
        about(&claim(
            "command-refused",
            &[
                "Access denied",
                "sh",
                "-c",
                "echo 'Call failed: Access denied' >&2; exit 1",
            ],
        )),
        Answer::Ok(content("Call failed: Access denied\n"))
    );
    // A command that worked was refused nothing, whatever it printed.
    assert_eq!(
        about(&claim(
            "command-refused",
            &["Access denied", "echo", "Access denied"]
        )),
        Answer::Failed(
            "it was not refused: Access denied; the command: echo Access denied".to_owned()
        )
    );
    // And one that failed for another reason is no answer about the
    // refusal -- nor are the refusal's words on its output.
    assert_eq!(
        about(&claim(
            "command-refused",
            &[
                "Access denied",
                "sh",
                "-c",
                "echo Access denied; echo 'Unknown object' >&2; exit 1",
            ],
        )),
        Answer::Failed(
            "it exited with exit status: 1, and its complaint does not say \"Access denied\": \
             Access denied\nUnknown object; the command: sh -c echo Access denied; echo \
             'Unknown object' >&2; exit 1"
                .to_owned()
        )
    );
    let Answer::Failed(why) = about(&claim(
        "command-refused",
        &["Access denied", "/nonexistent/program"],
    )) else {
        panic!("a program that is not there refused nothing");
    };
    assert!(why.contains("could not be run"), "{why}");
}

#[test]
fn a_failure_quotes_the_answer_it_did_get() {
    assert_eq!(
        about(&claim("command-contains", &["na", "echo", "s \"yes\""])),
        Answer::Failed(
            "nothing in the output matched \"na\": s \"yes\"; the command: echo s \"yes\""
                .to_owned()
        ),
    );
    assert_eq!(
        about(&claim("command-contains", &["na", "true"])),
        Answer::Failed(
            "nothing in the output matched \"na\": it printed nothing; the command: true"
                .to_owned()
        ),
    );
}

#[test]
fn a_link_that_points_where_it_should() {
    let target = file("link-target", "x");
    let path = target.directory.place().join("link");
    std::os::unix::fs::symlink(&*target, &path).expect("a symbolic link");
    let path = path.to_string_lossy().into_owned();

    assert_eq!(
        about(&claim("symlink-ends-with", &[&path, "link-target"])),
        Answer::Ok(value(&*target))
    );
    let Answer::Failed(why) = about(&claim("symlink-ends-with", &[&path, "somewhere/else"])) else {
        panic!("it does not point there");
    };
    assert!(why.contains("points at"), "{why}");

    let plain = file("not-a-link", "x");
    assert!(matches!(
        about(&claim("symlink-ends-with", &[&plain, "x"])),
        Answer::Failed(_)
    ));
}

#[test]
fn a_mode_that_is_not_the_one_claimed_says_the_one_it_is() {
    use std::os::unix::fs::PermissionsExt as _;
    let path = file("mode", "x");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives the file it just made the mode it claims"
    )]
    std::fs::set_permissions(&*path, std::fs::Permissions::from_mode(0o640))
        .expect("a settable mode");

    assert_eq!(
        about(&claim("file-mode", &[&path, "640"])),
        Answer::Ok(value("640"))
    );
    let Answer::Failed(why) = about(&claim("file-mode", &[&path, "644"])) else {
        panic!("it is not 644");
    };
    // The path, what it is and what was wanted: a departure said whole.
    assert_eq!(why, format!("{} is 640, not 644", &*path), "{why}");
}

#[test]
fn an_owner_is_looked_up_where_the_names_are() {
    // This test runs as whoever runs it, so what is asserted is the
    // lookup rather than a particular name: the file belongs to somebody,
    // and claiming it belongs to root is wrong unless it does.
    let path = file("owner", "x");
    let Answer::Failed(why) = about(&claim("file-owner", &[&path, "definitely_not_a_user"])) else {
        panic!("nobody is called that");
    };
    assert!(
        why.contains("owned by") || why.contains("does not name"),
        "{why}"
    );
    // And the owner that was wanted, beside the one found.
    assert!(why.contains(", not \"definitely_not_a_user\""), "{why}");
}

#[test]
fn an_owner_given_as_a_number_is_compared_as_one() {
    // The build takes a numeric owner as it is, so the claim has to as
    // well: looked up as a name, 33 would be "www-data" and never "33".
    use std::os::unix::fs::MetadataExt as _;
    let path = file("numeric", "x");
    let metadata = std::fs::metadata(&*path).expect("there");
    let (uid, gid) = (metadata.uid().to_string(), metadata.gid().to_string());

    assert_eq!(
        about(&claim("file-owner", &[&path, &uid])),
        Answer::Ok(value(&uid))
    );
    assert_eq!(
        about(&claim("file-group", &[&path, &gid])),
        Answer::Ok(value(&gid))
    );
    let other = (metadata.uid() + 1).to_string();
    let Answer::Failed(why) = about(&claim("file-owner", &[&path, &other])) else {
        panic!("it is not owned by {other}");
    };
    assert!(why.ends_with(&format!("{uid}, not {other}")), "{why}");
}

#[test]
fn a_private_key_under_the_directory_is_found_and_named() {
    let root = directory("keys");
    let deeper = root.directory.place().join("deeper");
    std::fs::create_dir_all(&deeper).expect("a writable temporary directory");
    let key = deeper.join("id_ed25519");
    std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nnot really\n")
        .expect("a writable file");

    let Answer::Failed(why) = about(&claim("no-private-keys", &[&root])) else {
        panic!("there is one, two directories down");
    };
    assert!(why.contains("id_ed25519"), "and it says which file: {why}");

    // Under a tree the claim names as a service's own, passed over --
    // that tree alone.
    let own = deeper.display().to_string();
    assert_eq!(
        about(&claim("no-private-keys", &[&root, &own])),
        Answer::Ok(value(format!(
            "0 files under {} looked at, none like a private key",
            root.path
        )))
    );
    let Answer::Failed(_) = about(&claim("no-private-keys", &[&root, &format!("{own}er")])) else {
        panic!("another tree passed over, and the key found");
    };

    std::fs::remove_file(&key).expect("it goes again");
    std::fs::write(deeper.join("notes"), "nothing secret\n").expect("a writable file");
    assert_eq!(
        about(&claim("no-private-keys", &[&root])),
        Answer::Ok(value(format!(
            "1 file under {} looked at, none like a private key",
            root.path
        )))
    );

    // Two: the first by name is said ([`in_walking_order`]).
    for name in ["id_b", "id_a"] {
        std::fs::write(deeper.join(name), "-----BEGIN PRIVATE KEY-----\n")
            .expect("a writable file");
    }
    let Answer::Failed(why) = about(&claim("no-private-keys", &[&root])) else {
        panic!("there are two");
    };
    assert!(why.contains("id_a") && !why.contains("id_b"), "{why}");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_directory_is_walked_the_same_in_every_order_listed(
        (listed, shuffled) in proptest::collection::btree_map(
            "[a-z_.]{1,6}",
            proptest::sample::select(vec![Listed::Directory, Listed::File, Listed::Other]),
            0..12,
        )
        .prop_flat_map(|listed| {
            let listed: Vec<(std::ffi::OsString, Listed)> =
                listed.into_iter().map(|(name, kind)| (name.into(), kind)).collect();
            (Just(listed.clone()), Just(listed).prop_shuffle())
        })
    ) {
        let walked = in_walking_order(shuffled);
        // The files by name, then the directories by name; nothing else.
        let of = |wanted: Listed| -> Vec<std::ffi::OsString> {
            listed
                .iter()
                .filter(|(_, kind)| *kind == wanted)
                .map(|(name, _)| name.clone())
                .collect()
        };
        prop_assert_eq!(walked, (of(Listed::File), of(Listed::Directory)));
    }
}

#[test]
fn a_log_file_of_its_own_is_found_and_named_and_the_journal_is_not_one() {
    // What a machine looks like that keeps to the rule: the journal's
    // files under its own directory, a link to the documentation, a log
    // that is a link to /dev/null, directories a package made and nothing
    // writes into.
    let root = directory("logs");
    let log = |path: &str| root.directory.place().join(path);
    for directory in ["journal/0123", "apt", "runit/ssh"] {
        std::fs::create_dir_all(log(directory)).expect("a writable temporary directory");
    }
    std::fs::write(log("journal/0123/system.journal"), "LPKSHHRH").expect("written");
    std::os::unix::fs::symlink("/dev/null", log("dpkg.log")).expect("linked");
    std::os::unix::fs::symlink("../doc/README.logs", log("README")).expect("linked");
    let journal = log("journal");
    let journal = journal.to_string_lossy();
    assert_eq!(
        about(&claim("no-log-files", &[&root, &journal])),
        Answer::Ok(value(format!(
            "4 directories under {} walked, no file in them beside the journal but those \
                 excused",
            root.path
        )))
    );

    // A file of anybody's own, at the top or two directories down, empty
    // or not, is found -- every one of them, in order, three by name.
    for path in ["syslog", "apt/history.log", "runit/ssh/current", "wtmp"] {
        std::fs::write(log(path), "").expect("written");
    }
    let Answer::Failed(why) = about(&claim("no-log-files", &[&root, &journal])) else {
        panic!("four files of their own are four too many");
    };
    assert!(
        why.starts_with(&format!(
            "{0}/apt/history.log, {0}/runit/ssh/current, {0}/syslog, and 1 more",
            root.path
        )),
        "{why}"
    );
    assert!(
        why.ends_with(": a file of its own beside the journal"),
        "{why}"
    );

    // And one excused by name is excused, without the rest going with it.
    let wtmp = log("wtmp");
    let wtmp = wtmp.to_string_lossy();
    let Answer::Failed(why) = about(&claim("no-log-files", &[&root, &journal, &wtmp])) else {
        panic!("three are still three too many");
    };
    assert!(!why.contains("wtmp") && !why.contains("more"), "{why}");
}

#[test]
fn a_log_directory_that_cannot_be_looked_at_is_not_a_pass() {
    let Answer::Failed(why) = about(&claim("no-log-files", &["/nowhere/at/all"])) else {
        panic!("what is not there was not seen to hold no log");
    };
    assert!(why.contains("could not be looked at"), "{why}");
}

/// The first private key the walk under `root` finds, if any.
fn key_under(root: &std::path::Path, own: &[&str]) -> Result<Option<String>, Answer> {
    super::private_key_under(root, own).map(|looked| looked.key)
}

/// Requirement: a machine's own SSH host key lies under `/run`, which
/// the walk passes over as no part of the image, and a key in `/etc/ssh`
/// is found as any other (STD-STRUCT-27: a start writes nothing of the image's).
/// Technique: equivalence partitioning -- a key where the host key was
/// once made, a key under a name of its own beside it, and one under
/// `/run` alone. Oracle: the first file of each that begins like a
/// private key.
#[test]
fn a_host_key_in_etc_ssh_is_a_leak_like_any_other() {
    let scratch = directory("hostkey");
    let root = scratch.directory.place().to_path_buf();
    let made = root.join("run/atomos-ssh-host-key");
    std::fs::create_dir_all(&made).expect("a writable temporary directory");
    std::fs::write(
        made.join("ssh_host_ed25519_key"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nmade here\n",
    )
    .expect("a writable file");
    // Passed over as the machine's `/run` is (`NOT_THE_IMAGE`).
    let run = root.join("run").to_string_lossy().into_owned();
    assert_eq!(key_under(&root, &[run.as_str()]), Ok(None));
    let ssh = root.join("etc/ssh");
    std::fs::create_dir_all(&ssh).expect("a writable temporary directory");
    for name in ["ssh_host_ed25519_key", "service.key"] {
        let key = ssh.join(name);
        std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nleft here\n")
            .expect("a writable file");
        let found = key_under(&root, &[run.as_str()])
            .expect("readable")
            .expect("the key is found");
        assert!(found.ends_with(&format!("etc/ssh/{name}")), "{found}");
        std::fs::remove_file(&key).expect("removed");
    }
}

#[test]
fn a_snakeoil_key_is_a_leak_like_any_other() {
    // No machine makes one (the cryptography standard of 2026-12-13):
    // found where ssl-cert would have put it, it is found, and named.
    let scratch = directory("snakeoil");
    let root = scratch.directory.place().to_path_buf();
    let private = root.join("etc/ssl/private");
    std::fs::create_dir_all(&private).expect("a writable temporary directory");
    std::fs::write(
        private.join("ssl-cert-snakeoil.key"),
        "-----BEGIN PRIVATE KEY-----\nmade here\n",
    )
    .expect("a writable file");
    let found = key_under(&root, &[])
        .expect("readable")
        .expect("the snakeoil key is found");
    assert!(found.ends_with("ssl-cert-snakeoil.key"), "{found}");
}

#[test]
fn what_cannot_be_looked_at_is_not_a_pass() {
    // A root that is not there, or is a file rather than a directory, was
    // seen to hold no key by nobody.
    for root in ["/nonexistent/root", "/etc/hostname"] {
        let Answer::Failed(why) = about(&claim("no-private-keys", &[root])) else {
            panic!("{root} could not be looked in");
        };
        assert!(why.contains("could not be looked at"), "{why}");
    }
}

#[test]
fn a_host_key_in_a_root_filesystem_kept_inside_this_one_is_not_excused() {
    // The machine's own keys are the ones in its own /etc/ssh; a tree
    // kept inside it has an etc/ssh of its own, and a key there was put
    // there by something.
    let scratch = directory("nested-hostkey");
    let nested = scratch.directory.place().join("var/lib/machines/c/etc/ssh");
    std::fs::create_dir_all(&nested).expect("a writable temporary directory");
    std::fs::write(
        nested.join("ssh_host_ed25519_key"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nshipped\n",
    )
    .expect("a writable file");
    let found = key_under(scratch.directory.place(), &[])
        .expect("readable")
        .expect("a key that is not this machine's");
    assert!(found.contains("var/lib/machines"), "{found}");
}

#[test]
fn a_pipe_in_the_walk_is_passed_rather_than_waited_on() {
    // Opening a pipe waits for a writer; one under the root would have
    // held the daemon until it was killed, with no summary.
    let scratch = directory("pipe");
    let made = atomos_testkit::run::command("mkfifo")
        .arg(scratch.directory.place().join("a-pipe"))
        .status()
        .expect("mkfifo runs");
    assert!(made.success());
    assert_eq!(key_under(scratch.directory.place(), &[]), Ok(None));
}

#[test]
fn a_command_that_does_not_answer_is_stopped_and_named() {
    let started = std::time::Instant::now();
    let unran = super::output_within(&["sleep", "30"], std::time::Duration::from_secs(1))
        .expect_err("it does not finish in time");
    // No answer within its patience: the claim it answers met none
    // (M3.226).
    let super::Unran::Unanswered(why) = &unran else {
        panic!("an end that never came was taken for another: {unran:?}");
    };
    assert!(
        why.contains("sleep 30 did not answer within 1 seconds"),
        "{why}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert!(matches!(Answer::from(unran), Answer::Silent(_)));
}

#[test]
fn an_absence_is_not_shown_by_a_journal_read_that_left_a_file_out_every_time() {
    // Nothing printed, a file skipped each time: the claim that a line
    // is absent fails, saying why; the claim that one is present holds
    // where the reads found it all the same.
    let (_directory, journalctl) = crate::journal::tests::counting(
        "journalctl",
        "echo 'present'; echo 'An error was encountered while opening journal file or \
             directory /run/log/journal/x, ignoring file: Permission denied' >&2",
    );
    let absent = super::asked_check(
        "area:facet",
        &claim("command-excludes", &["absent", &journalctl]).check,
        &Asking::default(),
    );
    let super::Answer::Failed(why) = absent else {
        panic!("an absence held on an incomplete read: {absent:?}")
    };
    assert!(
        why.contains("left a journal file out in each of its 3 reads"),
        "{why}"
    );
    let present = super::asked_check(
        "area:facet",
        &claim("command-contains", &["present", &journalctl]).check,
        &Asking::default(),
    );
    assert!(matches!(present, super::Answer::Ok(_)), "{present:?}");
}

#[test]
fn a_key_after_its_certificates_is_found_and_the_words_alone_are_not() {
    // The build's rule, asked again on the machine: a bundle with the key
    // last is a key; a library carrying the words as a constant, and a
    // script that looks for them, are not.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-testd-bundle-")
        .tempdir()
        .expect("a directory of the test's own");
    let root = temporary.path();
    let mut library = b"\x7fELF\x02\x01\x01\x00".to_vec();
    library.extend_from_slice(&[0; 1024]);
    library.extend_from_slice(b"\x00-----BEGIN PRIVATE KEY-----\x00");
    std::fs::write(root.join("libcrypto.so.3"), library).expect("written");
    std::fs::write(
        root.join("check-keys"),
        "#!/bin/sh\ngrep -q -- '-----BEGIN PRIVATE KEY-----' \"$1\"\n",
    )
    .expect("written");
    assert_eq!(key_under(root, &[]), Ok(None));

    let certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(
        root.join("site.pem"),
        format!(
            "{}-----BEGIN PRIVATE KEY-----\nBBBB\n",
            certificate.repeat(8)
        ),
    )
    .expect("written");
    let found = key_under(root, &[])
        .expect("readable")
        .expect("the bundle's key is found");
    assert!(found.ends_with("site.pem"), "{found}");
}

/// Verifies: REQ-SEC-256. Technique: equivalence classes of the kinds the
/// daemon's own rule missed before the one judgement -- an age identity,
/// OpenPGP's secret key, `PuTTY`'s key file -- and of a binary that carries a
/// key's armour, or a key's opening amid other bytes, in its beginning. Oracle: the one judgement the build's
/// audit refuses by (`atomos_secret_patterns::private_key`): each a key
/// found on the machine, by its path.
#[test]
fn every_kind_the_one_judgement_knows_is_found_on_the_machine() {
    let age = ["AGE-SECRET", "-KEY-1", &"Q".repeat(58)].concat();
    let putty = ["PuTTY-User", "-Key-File-2"].concat();
    let begin = ["-----BEG", "IN "].concat();
    for (name, contents) in [
        ("keys.txt", format!("# public key: age1\n{age}\n")),
        (
            "secret.asc",
            format!("{begin}PGP PRIVATE KEY BLOCK-----\n\nlQOYBF\n"),
        ),
        ("id.ppk", format!("{putty}: ssh-rsa\r\n")),
        (
            "blob",
            format!("\0\0{begin}OPENSSH PRIVATE KEY-----\nb3Bl\n"),
        ),
        (
            "lib.so",
            format!("\x7FELF\0KEY={begin}RSA PRIVATE KEY-----\x1eSSL"),
        ),
    ] {
        let scratch = directory("kinds");
        let root = scratch.directory.place();
        std::fs::write(root.join(name), contents).expect("written");
        let found = key_under(root, &[])
            .expect("readable")
            .expect("the key is found");
        assert!(found.ends_with(name), "{found}");
    }
}

#[test]
fn the_machine_s_zone_is_asked_without_the_caller_s() {
    let named = |zone| {
        super::dated(zone)
            .command()
            .get_envs()
            .map(|(key, value)| (key.to_owned(), value.map(ToOwned::to_owned)))
            .collect::<Vec<_>>()
    };
    assert_eq!(named(None), [("TZ".into(), None)]);
    assert_eq!(
        named(Some("Pacific/Kiritimati")),
        [("TZ".into(), Some("Pacific/Kiritimati".into()))]
    );
}

#[test]
fn the_zone_this_machine_is_in_is_asked_of_the_c_library() {
    // Whatever zone the machine running this test is in, it is in *that*
    // one and not in another: the answer is a comparison rather than a
    // table, so the test needs no fixture and is right in every season.
    let here = std::fs::read_link("/etc/localtime")
        .map_or_default(|target| target.to_string_lossy().into_owned());
    let mine = here.split("zoneinfo/").nth(1).unwrap_or("UTC").to_owned();

    // Its raw answer: the offset and abbreviation `date` gave, the one
    // value the claim is judged by.
    let offset = super::dated(None)
        .output(
            atomos_syscall_process::supervision::Bound::Within(super::PATIENCE),
            None,
        )
        .expect("date runs");
    assert_eq!(
        about(&claim("timezone", &[&mine])),
        Answer::Ok(value(String::from_utf8_lossy(&offset.output).trim())),
        "{mine}"
    );

    // And somewhere else is somewhere else. Kiritimati is fourteen hours
    // ahead of UTC, so no machine anywhere agrees with it and with its own
    // zone at once -- unless it is there, which is why the machine's own
    // zone is excluded rather than assumed.
    let elsewhere = if mine == "Pacific/Kiritimati" {
        "Pacific/Niue"
    } else {
        "Pacific/Kiritimati"
    };
    let Answer::Failed(why) = about(&claim("timezone", &[elsewhere])) else {
        panic!("this machine is not in {elsewhere}");
    };
    assert!(why.contains(elsewhere), "{why}");
}

#[test]
fn the_console_holds_the_layout_where_it_holds_the_compiled_keymap() {
    use super::keymap_held;

    let directory = directory("held");
    let at = std::path::Path::new(&*directory);
    let console = at.join("console");
    let console_said = console.to_string_lossy().into_owned();
    let held = |argv: &[&str]| keymap_held("de", at, argv);
    let Answer::Failed(why) = held(&["true"]) else {
        panic!("no compiled keymap to compare with");
    };
    assert!(
        why.ends_with("holds no one keymap the build compiled for de"),
        "{why}"
    );
    // Not a gzip file: zcat fails, and says so.
    let cache = at.join("cached_UTF-8_del.kmap.gz");
    std::fs::write(&cache, "keycode 16 = +U+0071\n").expect("written");
    let Answer::Failed(why) = held(&["true"]) else {
        panic!("a cache that cannot be read compares with nothing");
    };
    assert!(why.contains("could not be read"), "{why}");
    std::fs::write(at.join("cached_UTF-8_del.kmap"), "keycode 16 = +U+0071\n").expect("written");
    let gzipped = atomos_testkit::run::command("gzip")
        .args(["-f", "-n"])
        .arg(at.join("cached_UTF-8_del.kmap"))
        .status()
        .expect("gzip runs");
    assert!(gzipped.success());
    let Answer::Failed(why) = held(&["false"]) else {
        panic!("a console that cannot be read holds nothing");
    };
    assert!(why.starts_with("the console could not be read: "), "{why}");
    let Answer::Failed(why) = held(&["/nonexistent/dumpkeys"]) else {
        panic!("a console that cannot be read holds nothing");
    };
    assert!(why.starts_with("the console could not be read: "), "{why}");
    // The kernel's own encoding of a letter, as `dumpkeys` prints it.
    std::fs::write(&console, "keycode 16 = +0x0b71\n").expect("written");
    assert_eq!(
        held(&["cat", &console_said]),
        Answer::Ok(value("1 of 1 keys loaded as de compiled them"))
    );
    std::fs::write(&console, "keycode 16 = +0x0b61\n").expect("written");
    let Answer::Failed(why) = held(&["cat", &console_said]) else {
        panic!("another layout is not this one");
    };
    assert!(
        why.starts_with("the console is holding another layout"),
        "{why}"
    );
}

#[test]
fn the_compiled_keymap_is_the_one_cache_of_a_keymap_there() {
    use super::compiled_keymap;

    let directory = directory("keymap");
    let at = std::path::Path::new(&*directory);
    assert_eq!(compiled_keymap(&at.join("absent")), None, "no directory");
    std::fs::write(at.join("cached_setup_font.sh"), "").expect("written");
    std::fs::write(at.join("remap.kmap.gz"), "").expect("written");
    assert_eq!(compiled_keymap(at), None, "no cache of a keymap");
    std::fs::write(at.join("cached_UTF-8_del.kmap.gz"), "").expect("written");
    assert_eq!(
        compiled_keymap(at),
        Some(at.join("cached_UTF-8_del.kmap.gz"))
    );
    std::fs::write(at.join("cached_ISO-8859-15_del.kmap.gz"), "").expect("written");
    assert_eq!(compiled_keymap(at), None, "two to choose between");
}

#[test]
fn a_keymap_is_read_as_the_character_each_key_plainly_makes() {
    use super::characters;

    // Both dialects, and everything that is not a character.
    // Both dialects, as the two tools print them -- a letter with a `+`
    // in front -- and everything that is not a character.
    let printed = "keymaps 0-127\n\
                       keycode   1 = 0xf01b\n\
                       keycode  21 = +0x0b7a         +0x0b5a\n\
                       keycode  16 = +U+0071 +U+0051 Control_q\n\
                       keycode   2 = 0x0031          0x0021\n\
                       \tkeycode  12 = U+00DF          U+003F\n\
                       keycode  44 = y\n\
                       keycode  nonsense = 0x0078\n\
                       keycode 200 =\n\
                       something else entirely\n";
    let read = characters(printed);

    assert_eq!(read[&21], 0x7a, "a letter, the plain column");
    assert_eq!(read[&16], 0x71, "and a letter as ckbcomp writes it");
    assert_eq!(read[&2], 0x31, "a key that is not a letter");
    assert_eq!(read[&12], 0xdf, "and the other dialect, however indented");
    assert_eq!(
        read.len(),
        4,
        "a function key, a name, a keycode that is not a number and an empty \
             binding are none of them a layout's business: {read:?}"
    );
}

/// Requirement decision 0277 §3: partition of a test of steps' kinds,
/// each the one word `atomos_test_world::steps` defines for the build
/// and the daemon alike -- the run's to do and ask, never the machine's.
/// Oracle: docs/boot/testd.md's kinds.
#[test]
fn a_test_of_steps_and_its_acts_are_the_run_s_by_the_world_s_own_words() {
    use atomos_test_world::steps::{DISTURB, RESTART, STEPS, UPGRADE};

    for kind in [STEPS, RESTART, DISTURB, UPGRADE] {
        assert!(
            matches!(
                super::asked_check(
                    "area:facet",
                    &crate::program::tests::sample(kind),
                    &Asking::default()
                ),
                Answer::Elsewhere(_)
            ),
            "{kind}"
        );
    }
}

#[test]
fn what_this_machine_cannot_answer_is_named_rather_than_passed() {
    for kind in [
        "port-open",
        "port-closed",
        "echo-answered",
        "echo-unanswered",
        "routes",
        "no-route",
        "forwards-port",
        "echoed",
        "not-echoed",
        "resolves",
        "resolves-not",
        "http",
        "http-not",
        "http-node",
        "http-node-not",
        "tls",
        "tls-not",
        "clocked",
        "not-clocked",
        "nts-time",
        "leased",
        "not-leased",
        "apart",
        "name-refused",
        "name-held",
        "names-reloaded",
        "exposed",
        "exposed-not",
        "encrypted",
        "encrypted-not",
        "latency",
        "latency-not",
        "synproxied",
        "window-scaled",
        "unspoofed",
        "bogon-refused",
        "proven",
        "dhcp-flood-withstood",
        "proxy-untold",
        "dhcp-alone",
        "reflected",
        "reflected-under-flood",
        "answered-afar",
        "audited",
        "audited-not",
        "ssh-audited",
        "ssh-identified",
        "tls-audited",
        "joined",
        "joined-out",
        "wires-encrypted",
        "kept",
        "logs-in",
        "greets",
        "answers-for",
        "answers-not-for",
        "reached-apart",
        "artefact",
        // A test's steps and its acts, which the run does and asks
        // (decision 0277 §3).
        "steps",
        "restart",
        "disturb",
        "upgrade",
    ] {
        let Answer::Elsewhere(who) = super::asked_check(
            "area:facet",
            &crate::program::tests::sample(kind),
            &Asking::default(),
        ) else {
            panic!("{kind} is not a question for the machine itself");
        };
        assert!(!who.is_empty(), "and it says whose question it is");
    }
}

/// Verifies: REQ-TEST-862. Technique: partition. Oracle: specification.
#[test]
fn a_copy_s_claim_is_held_to_the_record_of_its_source_and_elsewhere_without_one() {
    // Roadmap M3.227: asked of the machine, held to the record the test
    // lays -- which no test laid here, so said to be the project's.
    for (kind, fields) in [
        ("file-matches-source", &["/etc/motd", "./motd"][..]),
        ("mode-from-source", &["/etc/motd", "./motd"]),
        (
            "tree-matches-source",
            &["/srv/www", "./site", "no-dotfiles"],
        ),
    ] {
        assert_eq!(
            about(&claim(kind, fields)),
            Answer::elsewhere(crate::sources::UNHANDED),
            "{kind}"
        );
    }
}

#[test]
fn a_claim_about_a_link_s_neighbours_is_asked_of_the_machine_s_model() {
    // Oracle: docs/boot/testd.md -- the machine answers it; on a host
    // with no atomos Network Manager, its model is not there to ask.
    let answer = about(&claim("neighbour-untold", &["lan", "fibre"]));
    assert_eq!(
        answer.word(),
        "failed",
        "asked of a model that is not there"
    );
    assert!(
        answer.detail().contains("de.ts13.atomos.NetworkManager"),
        "{}",
        answer.detail()
    );
}

#[test]
fn a_claim_about_what_is_not_built_is_asked_and_is_never_a_failure() {
    // Where it holds, it holds; where it does not, the claim says why.
    let there = file("unbuilt-there", "x");
    let holding = claim("unbuilt", &["the reason", "path-is", &there, "anything"]);
    assert_eq!(about(&holding), Answer::Ok(value("file")));
    let missing = claim(
        "unbuilt",
        &[
            "the unit is Q-149's to decide",
            "path-is",
            "/nowhere/at/all",
            "file",
        ],
    );
    assert_eq!(
        about(&missing),
        Answer::Unbuilt("the unit is Q-149's to decide".to_owned())
    );
    // A kind that compares, by whether it holds: not built where it
    // does not, its values with it -- never failed.
    let room = claim("unbuilt", &["why", "memory-available", "0", "at-least"]);
    assert!(
        matches!(about(&room), Answer::Ok(Said::Whole(ref bytes)) if bytes.bytes().all(|byte| byte.is_ascii_digit())),
        "the inner answer, its bytes its raw answer: {:?}",
        about(&room)
    );
    let cramped = claim("unbuilt", &["why", "memory-available", "1", "less-than"]);
    assert_eq!(about(&cramped), Answer::Unbuilt("why".to_owned()));
    // And one with nothing inside it is no claim: refused where its line
    // is read.
    assert!(crate::program::tests::read("area:facet", "unbuilt", &["why"]).is_err());
}

/// Verifies: M4.283 (a provoking claim's line, the coordinator's ruling
/// of 2026-12-29). Technique: partition over its fields (too few to hold
/// a claim; a declaration of no enforcer's). Oracle: docs/boot/testd.md's
/// `provoking`.
#[test]
fn a_provoking_claim_without_a_refusal_or_a_claim_inside_it_is_refused() {
    let read = |fields: &[&str]| crate::program::tests::read("a:b", "provoking", fields);
    assert!(read(&["seccomp", "errno", "socket"]).is_err());
    let Err(why) = read(&["nobody", "errno", "socket", "path-is", "/", "anything"]) else {
        panic!("nobody is no enforcer");
    };
    assert!(why.contains("an enforcer"), "{why}");
}

/// Verifies: a claim asked once a unit's start is over, which holds no
/// claim inside it, is refused where its line is read, before anything is
/// waited for. Technique: example. Oracle: docs/boot/testd.md's
/// `once-started`.
#[test]
fn a_claim_asked_once_a_unit_s_start_is_over_with_no_claim_inside_it_fails() {
    assert!(
        crate::program::tests::read(
            "a:b",
            atomos_test_world::patience::ONCE_STARTED,
            &["a.timer", "200"]
        )
        .is_err()
    );
}

#[test]
fn a_kind_this_daemon_has_never_heard_of_is_not_quietly_ignored() {
    // Which is what the two halves disagreeing about the format looks
    // like, and it is worth seeing.
    let Err(why) = crate::program::tests::read("area:facet", "something-new", &["a"]) else {
        panic!("an unknown kind is no claim");
    };
    assert!(why.contains("is no kind of claim"), "{why}");

    // The right kind with the wrong number of fields is the same thing.
    assert!(crate::program::tests::read("area:facet", "file-contains", &["only-a-path"]).is_err());
}

/// What a clock makes of a request.
type Answering = fn(&[u8]) -> Vec<u8>;

/// A clock on this machine that answers one request the way `answer`
/// makes of it.
fn a_clock(answer: Answering) -> std::net::SocketAddrV4 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
    let std::net::SocketAddr::V4(at) = socket.local_addr().expect("its address") else {
        panic!("bound to an IPv4 address");
    };
    std::thread::spawn(move || {
        let mut request = [0_u8; 512];
        if let Ok((length, from)) = socket.recv_from(&mut request) {
            let _ = socket.send_to(&answer(&request[..length]), from);
        }
    });
    at
}

/// A server's answer: mode 4, the request's transmit time as its origin,
/// and a leap indicator that says it is not synchronised yet.
fn served(request: &[u8]) -> Vec<u8> {
    let mut answer = vec![0_u8; 48];
    answer[0] = 0xe4;
    answer[24..32].copy_from_slice(&request[40..48]);
    answer
}

#[test]
fn a_clock_answers_when_it_answers_this_request_synchronised_or_not() {
    // Its raw answer: the alarm (LI 3) and stratum 0 it said, in 48 bytes.
    assert_eq!(
        super::asked_for_the_time(a_clock(served)),
        Ok(value("LI 3 stratum 0 mode 4, 48 bytes"))
    );
}

#[test]
fn only_a_server_s_answer_to_this_request_is_an_answer() {
    let answers: [(Answering, &str); 3] = [
        (
            |request| {
                let mut answer = served(request);
                answer[0] = 0x23;
                answer
            },
            "in mode 3",
        ),
        (|request| served(request)[..47].to_vec(), "47 bytes"),
        (
            |request| {
                let mut answer = served(request);
                answer[31] ^= 1;
                answer
            },
            "not this request",
        ),
    ];
    // Another answer than a server's to this request (M3.226).
    for (answer, why) in answers {
        let Err(Failing {
            outcome: Outcome::Otherwise,
            why: refused,
        }) = super::asked_for_the_time(a_clock(answer))
        else {
            panic!("{why}: taken for a server's answer, or for no answer");
        };
        assert!(refused.contains(why), "{refused:?}");
    }
}

#[test]
fn a_clock_that_is_not_there_does_not_answer() {
    // A port that was bound and given back: nobody listens there.
    let at = {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
        let std::net::SocketAddr::V4(at) = socket.local_addr().expect("its address") else {
            panic!("bound to an IPv4 address");
        };
        at
    };
    // Its port said unreachable, a refusal of the connected socket's
    // question -- where the kernel's ICMP budget, which every test on
    // the host shares, lets it be said; else no answer (both mapped by
    // `Failing::of`'s own test). Either way it fails, and says what it
    // asked.
    let asked = super::asked_for_the_time(at);
    let Err(failed) = &asked else {
        panic!("nobody is there, and it answered: {asked:?}");
    };
    assert!(
        failed.why.contains("for the time: its answer: "),
        "{failed:?}"
    );
}

#[test]
fn a_clock_is_asked_at_an_address() {
    let Answer::Failed(why) = about(&claim("ntp-answers", &["clock.example"])) else {
        panic!("a name is not an address");
    };
    assert!(why.contains("not an address"), "{why}");
    // At one, it is asked: whatever this machine's port 123 says, the
    // claim is understood.
    let answer = about(&claim("ntp-answers", &["127.0.0.1"]));
    assert!(
        !answer.detail().contains("does not understand") && answer.word() != "elsewhere",
        "{answer:?}"
    );
}

#[test]
fn the_ingress_program_is_asked_of_the_kernel_through_its_own_module() {
    // On a machine with no image's object, which this is, a failure
    // that names it.
    let Answer::Failed(why) = about(&claim("xdp-verdicts", &[])) else {
        panic!("a failure");
    };
    assert!(why.contains("/usr/lib/atomos/xdp/ingress.o"), "{why}");
}

#[test]
fn a_value_and_content_are_said_by_sha_256_as_fips_180_4_gives_it() {
    // Technique: known-answer test. Oracle: FIPS 180-2's example "abc" (B.1;
    // 180-4 prints none, pointing to NIST's example values) and the digest of
    // nothing.
    let abc: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert_eq!(
        content("abc"),
        Said::Digest {
            length: 3,
            sha256: abc
        }
    );
    assert_eq!(value("abc"), Said::Whole("abc".to_owned()));
    let long = "abc".repeat(100);
    assert!(matches!(value(&long), Said::Digest { length: 300, .. }));
    assert_eq!(
        content("").written(),
        "0 sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn a_page_claim_s_request_content_is_asked_by_its_digest_alone_whatever_its_length() {
    // Technique: breaker -- a login's JSON body, a password in it, in
    // base64 as `atomos test` fills it in, short enough that the line would
    // say it whole; the same claim unbuilt; and a page without content.
    // Oracle: the specification's rule that content is said by its length
    // and SHA-256 alone, however short (docs/boot/testd.md, "What it
    // says"): neither the base64 nor the password is on the line, the
    // digest of the base64 is, and every other field stands as written.
    use std::time::Duration;

    use atomos_test_answer::{Answer as Line, Speaker};

    let password = "dummy-correct-horse-2";
    let body = format!("{{\"user\":\"admin\",\"password\":\"{password}\"}}");
    let base64 = atomos_cryptography::base64::encode(body.as_bytes());
    let fields = |content: &str| -> Vec<String> {
        [
            "lan",
            "lan",
            "https://gw/login",
            "200",
            "5",
            "POST",
            "application/json",
            "login.json",
            content,
        ]
        .map(str::to_owned)
        .to_vec()
    };
    let digest = Said::content(base64.as_bytes(), atomos_cryptography::digest::content).written();
    let line = |kind: &str, fields: Vec<String>| {
        let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
        let claim = Claim {
            origin: "pages:3".to_owned(),
            ..crate::program::tests::claimed("web:login", kind, &fields)
        };
        Answer::Ok(value("200")).line(Speaker::Prober, &claim, (None, Duration::ZERO, 1), &OWN)
    };
    for kind in ["http", "http-not", "http-node", "http-node-not"] {
        // A node's claim names its JSONPath query after the content.
        let with = |content: &str| {
            let mut fields = fields(content);
            if kind.starts_with("http-node") {
                fields.push("$.ok".to_owned());
            }
            fields
        };
        let said = line(kind, with(&base64));
        assert!(
            !said.contains(&base64) && !said.contains(password),
            "{said}"
        );
        assert_eq!(
            Line::read(&said).and_then(|line| line.asked),
            Some(Said::Whole(with(&digest).join("\t"))),
            "{kind}"
        );
    }
    let mut unbuilt = vec!["the pages module".to_owned(), "http".to_owned()];
    unbuilt.extend(fields(&base64));
    let said = line("unbuilt", unbuilt);
    assert!(!said.contains(&base64), "{said}");
    assert!(said.contains(&digest), "{said}");
    // No content: `-` stands as written.
    let said = line("http", fields("-"));
    assert_eq!(
        Line::read(&said).and_then(|line| line.asked),
        Some(Said::Whole(fields("-").join("\t")))
    );
}

#[test]
fn every_answer_line_says_its_kind_what_was_asked_its_raw_answer_and_when() {
    // Technique: partition by verdict -- held, measured, compared and
    // holding, failed, elsewhere -- of one claim's line. Oracle: the
    // specification (docs/boot/testd.md, "What it says"): a held answer
    // carries its raw answer, one that did not hold none; every answer
    // its kind, its fields as what was asked, and its time.
    use std::time::Duration;

    use atomos_test_answer::{Answer as Line, Speaker};

    let claim = Claim {
        origin: "hostname:4".to_owned(),
        ..crate::program::tests::claimed(
            "system:hostname/live",
            "file-equals",
            &["/etc/hostname", "gw"],
        )
    };
    let (took, at) = (Duration::from_millis(2), 1_798_134_594_000);
    let line = |answer: &Answer| {
        Line::read(&answer.line(Speaker::Machine, &claim, (None, took, at), &OWN))
            .expect("an answer line")
    };
    for (answer, raw) in [
        (Answer::Ok(value("gw")), Some(value("gw"))),
        (
            Answer::Measured("LI 0, stratum 1".to_owned()),
            Some(value("LI 0, stratum 1")),
        ),
        (
            Answer::compared(true, "gw".to_owned(), "gw".to_owned(), "gw".to_owned()),
            Some(value("gw")),
        ),
        (
            Answer::compared(false, "gx".to_owned(), "gw".to_owned(), "gx".to_owned()),
            None,
        ),
        (Answer::Failed("gx".to_owned()), None),
        (Answer::elsewhere("the prober"), None),
        (Answer::Unbuilt("later".to_owned()), None),
        (Answer::Unjudged("not made".to_owned()), None),
    ] {
        let read = line(&answer);
        assert_eq!(read.kind.as_deref(), Some("file-equals"), "{answer:?}");
        assert_eq!(
            read.asked,
            Some(Said::Whole("/etc/hostname\tgw".to_owned())),
            "{answer:?}"
        );
        assert_eq!(read.raw, raw, "{answer:?}");
        assert_eq!(read.at, Some(at), "{answer:?}");
        assert_eq!(answer.raw(), raw, "{answer:?}");
    }
    // A question longer than a value said whole is said by its digest.
    let long = Claim {
        origin: "hostname:4".to_owned(),
        ..crate::program::tests::claimed("system:hostname/live", "timezone", &[&"x".repeat(300)])
    };
    let read = Line::read(&Answer::Ok(content("1")).line(
        Speaker::Machine,
        &long,
        (None, Duration::ZERO, at),
        &OWN,
    ))
    .expect("an answer line");
    assert!(
        matches!(read.asked, Some(Said::Digest { length: 300, .. })),
        "{read:?}"
    );
    assert_eq!(read.raw, Some(content("1")));
    // The machine's clock, by which a verdict is dated, is after the day
    // this was written.
    assert!(super::now() > at, "{}", super::now());
}

#[test]
fn the_word_and_the_detail_are_what_the_report_prints() {
    let held = Answer::Ok(value("gw01"));
    assert_eq!(held.word(), "ok");
    assert_eq!(held.detail(), "");
    let measured = Answer::Measured("38 ns".to_owned());
    assert_eq!((measured.word(), measured.detail()), ("ok", "38 ns"));
    assert!(measured.holds() && held.holds());
    assert!(!Answer::Failed(String::new()).holds());
    assert_eq!(Answer::Failed("why".to_owned()).word(), "failed");
    assert_eq!(Answer::Failed("why".to_owned()).detail(), "why");
    assert_eq!(Answer::elsewhere("who").word(), "elsewhere");
    assert_eq!(Answer::elsewhere("who").detail(), "who");
}

#[test]
fn the_machine_id_is_kept_where_atomos_init_said_it_kept_it_and_nowhere_else() {
    use super::kept_as_said;
    let id = "4f1c2b8a9e7d4c3b8a1f2e3d4c5b6a79";
    // As journald shows it, its identifier taken off -- and as the
    // console shows it, with it.
    let kept = format!("the machine ID is {id}, kept on vda1\n");
    // Its raw answer says where the ID was kept, and never the ID,
    // which machine-id(5) calls confidential.
    let held = |how: &str| {
        Answer::Ok(value(format!(
            "the ID the machine runs with is the one atomos-init said {how}"
        )))
    };
    assert_eq!(kept_as_said(&kept, id), held("kept on vda1"));
    let console = format!(
        "atomos-init: the machine ID is {id}, kept on /dev/vda1, which is at /efi for the \
             machine\n"
    );
    let on_the_esp = "kept on /dev/vda1, which is at /efi for the machine";
    assert_eq!(kept_as_said(&console, id), held(on_the_esp));
    let made = format!(
        "atomos-init: the machine ID is {id}, made now and kept on /dev/vda1, which is at \
             /efi for the machine\n"
    );
    let made_now = "made now and kept on /dev/vda1, which is at /efi for the machine";
    assert_eq!(kept_as_said(&made, id), held(made_now));
    // A class's device says its name after the ID, which is no word of
    // the ID's keeping (Q-273).
    let named = format!(
        "{made}atomos-init: the host name is desk-4f1c2b8a: the class's, with the first \
             digits of its ID\n"
    );
    assert_eq!(kept_as_said(&named, id), held(made_now));

    // Its negative counterparts: another ID than the one kept, one made
    // for this boot alone, and nothing said at all.
    let Answer::Failed(why) = kept_as_said(&kept, "0123456789abcdef0123456789abcdef") else {
        panic!("another ID passed");
    };
    assert!(why.contains(id) && why.contains("runs with"), "{why}");
    let this_boot = "atomos-init: the machine ID is made for this boot, because it could not \
                         be kept on the ESP: no partition\n";
    let Answer::Failed(why) = kept_as_said(this_boot, id) else {
        panic!("an ID made for this boot passed");
    };
    assert!(why.contains("could not be kept"), "{why}");
    let no_disk = "atomos-init: booted from no disk, so the machine ID is made for this boot\n";
    assert!(matches!(kept_as_said(no_disk, id), Answer::Failed(_)));
    let Answer::Failed(why) = kept_as_said("", id) else {
        panic!("silence passed");
    };
    assert!(why.contains("said nothing"), "{why}");
}

/// The ID a machine of [`a_started_machine`] runs with.
const STARTED_ID: &str = "4f1c2b8a9e7d4c3b8a1f2e3d4c5b6a79";

/// A machine laid out under a directory, as `atomos_hardware::esp`
/// reads one: started from `sda`, its ESP `sda1` -- the device the
/// directory's own file system is, mounted at `/efi` -- holding
/// [`STARTED_ID`], its root read from `sda5`.
fn a_started_machine() -> tempfile::TempDir {
    a_machine_started_from(None)
}

/// [`a_started_machine`], its ESP `sda1` the device numbered `esp` where it
/// is given: another device than the one mounted at `/efi`.
fn a_machine_started_from(esp: Option<&str>) -> tempfile::TempDir {
    use std::os::unix::fs::MetadataExt as _;
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    let put = |relative: &str, contents: &[u8]| {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, contents).expect("written");
    };
    let link = |relative: &str, target: &str| {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::os::unix::fs::symlink(target, path).expect("linked");
    };
    let status = std::fs::metadata(root).expect("there");
    let here = esp.map_or_else(
        || {
            format!(
                "{}:{}",
                atomos_syscall::fs::major(status.dev()),
                atomos_syscall::fs::minor(status.dev())
            )
        },
        str::to_owned,
    );
    let mut variable = vec![6, 0, 0, 0];
    variable.extend(
        "3B599EEF-711F-4E85-848C-AEAF99AFC259"
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes),
    );
    // Where efivarfs shows the variable systemd-stub sets: the Boot Loader
    // Interface's vendor GUID.
    put(
        "sys/firmware/efi/efivars/LoaderDevicePartUUID-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f",
        &variable,
    );
    for (name, numbers) in [("sda1", here.as_str()), ("sda5", "8:5")] {
        let kept = format!("pci0000:00/usb4/host0/block/sda/{name}");
        put(&format!("sys/devices/{kept}/partition"), b"1\n");
        link(
            &format!("sys/class/block/{name}"),
            &format!("../../devices/{kept}"),
        );
        link(
            &format!("sys/dev/block/{numbers}"),
            &format!("../../devices/{kept}"),
        );
    }
    put(
        &format!("run/udev/data/b{here}"),
        b"E:ID_PART_ENTRY_UUID=3b599eef-711f-4e85-848c-aeaf99afc259\n",
    );
    put("sys/block/dm-0/dm/name", b"root\n");
    put("sys/block/dm-0/slaves/sda5", b"");
    put(
        &format!("efi/{}", atomos_image_names::ESP_MACHINE_ID),
        format!("{STARTED_ID}\n").as_bytes(),
    );
    directory
}

/// Verifies: REQ-BOOT-269. Technique: example, alone and with a stick
/// beside it carrying the GUID too. Oracle: the requirement: the claim
/// judges by the disk the machine started from, never by what atomos-init
/// said of it, and fails nothing for a carrier atomos never mounts.
#[test]
fn the_machine_id_is_kept_on_the_esp_of_the_disk_the_root_is_read_from() {
    use super::kept_on_the_started_disk;
    let machine = a_started_machine();
    let root = machine.path();
    let held = "the ID the machine runs with is the one kept on sda1, at /efi, the ESP of sda, \
                the disk the running root is read from";
    assert_eq!(
        kept_on_the_started_disk(root, STARTED_ID),
        Answer::Ok(value(held))
    );
    // A stick beside it carrying the GUID too: named, never failed for.
    std::fs::write(
        root.join("run/udev/data/b8:17"),
        b"E:ID_PART_ENTRY_UUID=3B599EEF-711F-4E85-848C-AEAF99AFC259\n",
    )
    .expect("written");
    std::fs::create_dir_all(root.join("sys/devices/usb5/block/sdb/sdb1")).expect("made");
    std::fs::write(
        root.join("sys/devices/usb5/block/sdb/sdb1/partition"),
        b"1\n",
    )
    .expect("written");
    for place in ["sys/class/block/sdb1", "sys/dev/block/8:17"] {
        std::os::unix::fs::symlink("../../devices/usb5/block/sdb/sdb1", root.join(place))
            .expect("linked");
    }
    assert_eq!(
        kept_on_the_started_disk(root, STARTED_ID),
        Answer::Ok(value(format!(
            "{held}; sdb1 on another disk carries its GUID too, and is not mounted"
        )))
    );
}

/// Verifies: REQ-BOOT-269, Q-149. Technique: state transition, the claim
/// whole: what atomos-init said of the ID, then the disk it is kept on.
/// Oracle: the requirement -- both hold, or the claim fails at the first
/// that does not.
#[test]
fn the_claim_of_the_id_holds_where_atomos_init_kept_it_on_the_started_disk_s_esp() {
    use super::id_kept_under;
    let machine = a_started_machine();
    let root = machine.path();
    std::fs::create_dir_all(root.join("etc")).expect("made");
    std::fs::write(root.join("etc/machine-id"), format!("{STARTED_ID}\n")).expect("written");
    let kept = format!("the machine ID is {STARTED_ID}, kept on sda1\n");
    assert_eq!(
        id_kept_under(root, &kept),
        Answer::Ok(value(
            "the ID the machine runs with is the one kept on sda1, at /efi, the ESP of sda, the \
             disk the running root is read from"
        ))
    );
    // Said made for this boot: failed before any disk is looked at.
    let Answer::Failed(why) = id_kept_under(
        root,
        "the machine ID is made for this boot, because it could not be kept on the ESP: no \
         partition\n",
    ) else {
        panic!("an ID made for this boot passed");
    };
    assert!(why.contains("could not be kept"), "{why}");
    std::fs::remove_file(root.join("etc/machine-id")).expect("removed");
    let Answer::Failed(why) = id_kept_under(root, &kept) else {
        panic!("no /etc/machine-id passed");
    };
    assert!(
        why.starts_with("/etc/machine-id could not be read"),
        "{why}"
    );
}

/// Verifies: REQ-BOOT-269. Technique: the negative counterparts of
/// [`the_machine_id_is_kept_on_the_esp_of_the_disk_the_root_is_read_from`]:
/// another device at `/efi` than the ESP of the root's disk --
/// attack-r42's stick taken for it -- another ID there, none there, no
/// `/efi`, the ESP not known. Oracle: the requirement.
#[test]
fn a_machine_id_kept_on_another_esp_than_the_started_disk_s_fails_the_claim() {
    use super::kept_on_the_started_disk;
    let machine = a_started_machine();
    let Answer::Failed(why) =
        kept_on_the_started_disk(machine.path(), "0123456789abcdef0123456789abcdef")
    else {
        panic!("another ID passed");
    };
    assert!(why.contains("holds another ID"), "{why}");
    let other = a_machine_started_from(Some("8:1"));
    let Answer::Failed(why) = kept_on_the_started_disk(other.path(), STARTED_ID) else {
        panic!("another device at /efi passed");
    };
    assert!(
        why.starts_with("/efi is the device ") && why.contains(", not sda1, the ESP on sda"),
        "{why}"
    );
    let gone = a_started_machine();
    std::fs::remove_file(
        gone.path()
            .join("efi")
            .join(atomos_image_names::ESP_MACHINE_ID),
    )
    .expect("removed");
    let Answer::Failed(why) = kept_on_the_started_disk(gone.path(), STARTED_ID) else {
        panic!("no ID file passed");
    };
    assert!(why.contains("could not be read"), "{why}");
    let unmounted = a_started_machine();
    std::fs::remove_dir_all(unmounted.path().join("efi")).expect("removed");
    let Answer::Failed(why) = kept_on_the_started_disk(unmounted.path(), STARTED_ID) else {
        panic!("no /efi passed");
    };
    assert!(why.starts_with("/efi could not be read"), "{why}");
    let unknown = a_started_machine();
    std::fs::remove_dir_all(unknown.path().join("sys/block/dm-0")).expect("removed");
    let Answer::Failed(why) = kept_on_the_started_disk(unknown.path(), STARTED_ID) else {
        panic!("an unknown ESP passed");
    };
    assert!(
        why.starts_with(
            "the ESP the machine started from is not known: the boot loader's ESP is on sda"
        ),
        "{why}"
    );
}

#[test]
fn a_kernel_setting_s_claim_is_answered_from_the_kernel_s_own_proc_sys() {
    // Requirement: a claim of the kind is asked of the running kernel,
    // under /proc/sys. Technique: a setting every Linux kernel shows the
    // same, read by the claim's own dispatch. Oracle: uname(2)'s system
    // name, which `kernel.ostype` is.
    assert_eq!(
        about(&claim("kernel-setting", &["kernel.ostype", "Linux"])),
        Answer::Ok(value("Linux"))
    );
    assert!(matches!(
        about(&claim("kernel-setting-not", &["kernel/ostype", "Linux"])),
        Answer::Failed(_)
    ));
}

/// What came before an answer while the machine settled is said after its
/// reason, as the reason of one that had none, and not at all where nothing
/// came before it.
#[test]
fn what_came_before_an_answer_is_said_after_its_reason() {
    use atomos_test_answer::{Answer as Line, Speaker};

    use super::{Answer, value};
    let claim = crate::program::tests::claimed("a:b", "command-succeeds", &["false"]);
    let reason = |answer: &Answer, before: &str| {
        Line::read(&answer.line_after(
            Speaker::Prober,
            &claim,
            (None, std::time::Duration::ZERO, 1),
            &OWN,
            before,
        ))
        .expect("an answer line")
        .reason
    };
    let before = "held after failing 1 time; first: lost";
    assert_eq!(reason(&Answer::Ok(value("held")), before), before);
    assert_eq!(
        reason(&Answer::Measured("7 ms".to_owned()), before),
        format!("7 ms; {before}")
    );
    assert_eq!(reason(&Answer::Measured("7 ms".to_owned()), ""), "7 ms");
}

/// Verifies: REQ-PERIPHERAL-133. Technique: example. Oracle:
/// specification -- the daemon asks the machine's own filesystem and
/// kernel, by the kinds' fields as `docs/boot/testd.md` writes them.
#[test]
fn an_absence_and_a_missing_family_are_asked_by_their_fields() {
    assert_eq!(
        about(&claim("path-absent", &["/atomos-no-such-path"])),
        Answer::Ok(value("no such file or directory"))
    );
    assert!(matches!(
        about(&claim("path-absent", &["/"])),
        Answer::Failed(why) if why == "/ is there, a directory"
    ));
    // The local family, which every kernel has.
    assert!(matches!(
        about(&claim("address-family-unsupported", &["1"])),
        Answer::Failed(why) if why.contains(" family 1 ")
    ));
    // A family that is no number is no claim of the kind: refused as the
    // claims file is read, before anything is asked.
    let (claims, unreadable) =
        atomos_test_world::claim::read("a:b\t1\ta:-\taddress-family-unsupported\tbluetooth\n");
    assert!(
        claims.is_empty() && unreadable.len() == 1,
        "{claims:?} {unreadable:?}"
    );
}

#[test]
fn a_clock_that_hears_and_never_answers_is_no_answer() {
    // Requirement: M3.226 -- a question nothing answers within
    // its patience meets no answer. Technique: error guessing, a port
    // bound and never read. Oracle: the variant, and what it says it
    // asked.
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
    let std::net::SocketAddr::V4(at) = socket.local_addr().expect("its address") else {
        panic!("bound to an IPv4 address");
    };
    let asked = super::asked_for_the_time(at);
    let Err(Failing {
        outcome: Outcome::Silent,
        why,
    }) = &asked
    else {
        panic!("a clock that never answers answered: {asked:?}");
    };
    assert!(why.contains("for the time: its answer: "), "{why}");
    drop(socket);
}

/// A command with no program in it is not started: nothing ran, and it
/// says so.
#[test]
fn a_command_with_no_program_is_not_started() {
    let unran = super::ran_once(&[], atomos_testkit::timeout::Timeout::Answer.duration());
    assert!(
        matches!(&unran, Err(super::Unran::Unstarted(why)) if why.contains("no program")),
        "{unran:?}"
    );
}

/// Requirement: M3.226 -- what a caller says of a failure keeps
/// how it failed. Technique: equivalence partitioning over the
/// answers. Oracle: the same variant, its words said again; an answer
/// with no words of its own left as it is.
#[test]
fn a_failure_said_again_keeps_how_it_failed() {
    let again = |answer: Answer| answer.reworded(|why| format!("asked: {why}"));
    for (before, after) in [
        (
            Answer::Failed("x".to_owned()),
            Answer::Failed("asked: x".to_owned()),
        ),
        (
            Answer::Refused("x".to_owned()),
            Answer::Refused("asked: x".to_owned()),
        ),
        (
            Answer::Silent("x".to_owned()),
            Answer::Silent("asked: x".to_owned()),
        ),
        (
            Answer::Stopped("x".to_owned()),
            Answer::Stopped("asked: x".to_owned()),
        ),
        (
            Answer::Measured("x".to_owned()),
            Answer::Measured("asked: x".to_owned()),
        ),
        (
            Answer::Unbuilt("x".to_owned()),
            Answer::Unbuilt("asked: x".to_owned()),
        ),
        (
            Answer::Unasked("x".to_owned()),
            Answer::Unasked("asked: x".to_owned()),
        ),
        (
            Answer::Unjudged("x".to_owned()),
            Answer::Unjudged("asked: x".to_owned()),
        ),
        (
            Answer::compared(false, "x".to_owned(), "1".to_owned(), "2".to_owned()),
            Answer::compared(false, "asked: x".to_owned(), "1".to_owned(), "2".to_owned()),
        ),
        (Answer::Ok(value("x")), Answer::Ok(value("x"))),
        (Answer::elsewhere("who"), Answer::elsewhere("who")),
    ] {
        assert_eq!(again(before.clone()), after, "{before:?}");
    }
}

/// Requirement: M3.226 -- a path a claim could not read is not
/// there where it is not, refused where the system denied it.
/// Technique: equivalence partitioning over the errors a read meets.
/// Oracle: the outcome rules, and the words of a missing file.
#[test]
fn a_path_that_cannot_be_read_is_missing_or_refused_as_the_system_says() {
    let unread = |kind: std::io::ErrorKind| super::unread("/srv/x", &kind.into());
    assert_eq!(
        unread(std::io::ErrorKind::NotFound),
        Answer::Failed("/srv/x is not there".to_owned())
    );
    assert_eq!(
        unread(std::io::ErrorKind::NotADirectory),
        Answer::Failed("/srv/x is not there".to_owned())
    );
    let Answer::Refused(why) = unread(std::io::ErrorKind::PermissionDenied) else {
        panic!("a read the system denied was not refused");
    };
    assert!(why.starts_with("/srv/x could not be read: "), "{why}");
    let Answer::Failed(why) = unread(std::io::ErrorKind::IsADirectory) else {
        panic!("a directory read as a file is another answer");
    };
    assert!(why.starts_with("/srv/x could not be read: "), "{why}");
    let Answer::Refused(why) = super::unlooked(
        std::path::Path::new("/srv"),
        &std::io::ErrorKind::PermissionDenied.into(),
    ) else {
        panic!("a walk the system denied was not refused");
    };
    assert!(why.starts_with("/srv could not be looked at: "), "{why}");
}

/// Requirement: M3.226 -- a path that is not there fails every kind
/// that reads one, as another answer that names it; a clock nobody keeps
/// fails its claim. Technique: equivalence partitioning over the kinds
/// that read a path. Oracle: docs/boot/testd.md's kinds.
#[test]
fn a_path_that_is_not_there_fails_every_kind_that_reads_one() {
    let missing = "/nonexistent/file";
    for (kind, value) in [
        ("file-equals", "x"),
        ("file-mode", "644"),
        ("file-owner", "root"),
        ("file-group", "root"),
    ] {
        let answer = about(&claim(kind, &[missing, value]));
        assert_eq!(
            answer.outcome(),
            Some(Outcome::Otherwise),
            "{kind}: {answer:?}"
        );
        assert!(answer.detail().contains(missing), "{kind}: {answer:?}");
    }
    // TEST-NET-1 (RFC 5737): no clock is kept there.
    let unkept = about(&claim("ntp-answers", &["192.0.2.1"]));
    assert!(unkept.fails(), "{unkept:?}");
}

/// Requirement: M3.226 -- an error of the system is the failure
/// it says: a refusal where the system or the one asked turned the
/// asker away, no answer where nothing came in time, another answer
/// else. Technique: equivalence partitioning over the kinds of
/// `std::io::ErrorKind` the daemon meets. Oracle: the outcome rules
/// of the breaking run.
#[test]
fn an_error_of_the_system_fails_a_claim_as_it_turned_the_asker_away() {
    use std::io::ErrorKind;
    let failed = |kind| Answer::failed_by(kind, "why".to_owned());
    for kind in [
        ErrorKind::PermissionDenied,
        ErrorKind::ConnectionRefused,
        ErrorKind::ConnectionReset,
        ErrorKind::ConnectionAborted,
        ErrorKind::HostUnreachable,
        ErrorKind::NetworkUnreachable,
    ] {
        assert_eq!(failed(kind), Answer::Refused("why".to_owned()), "{kind:?}");
    }
    for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
        assert_eq!(failed(kind), Answer::Silent("why".to_owned()), "{kind:?}");
    }
    for kind in [
        ErrorKind::NotFound,
        ErrorKind::InvalidInput,
        ErrorKind::IsADirectory,
    ] {
        assert_eq!(failed(kind), Answer::Failed("why".to_owned()), "{kind:?}");
    }
}

#[test]
fn a_claim_whose_reader_finds_nothing_fails_naming_what_is_missing() {
    // Partition over the readers of the machine's own state, each asked
    // for something no host has -- a file, a unit that is no service, a
    // media type, a directory of fonts -- so that nothing on the host
    // is changed or decides the answer. Oracle: docs/boot/testd.md, a
    // claim whose subject is not there fails and says so; never a pass.
    let about_check =
        |claim: &Claim| super::asked_check(&claim.id, &claim.check, &Asking::default());
    let gone = "/nonexistent/atomos-made-up";
    let fonts = "/nonexistent/atomos-made-up-fonts";
    for (kind, fields, said) in [
        (
            "file-mode",
            &[gone, "644"][..],
            format!("{gone} is not there"),
        ),
        (
            "file-owner",
            &[gone, "root"],
            format!("{gone} is not there"),
        ),
        (
            "file-group",
            &[gone, "root"],
            format!("{gone} is not there"),
        ),
        ("file-equals", &[gone, "x"], format!("{gone} is not there")),
        (
            "memory-peak",
            &["atomos-made-up", "1024"],
            "`atomos-made-up` is no service's unit".to_owned(),
        ),
        (
            "default-application",
            &["x-atomos/made-up", "org.atomos.MadeUp.desktop"],
            "x-atomos/made-up opens in nothing".to_owned(),
        ),
    ] {
        assert_eq!(
            about_check(&claim(kind, fields)),
            Answer::Failed(said),
            "{kind}"
        );
    }
    let Answer::Failed(why) = about_check(&claim("font-scripts", &[fonts])) else {
        panic!("fonts that are not there draw a script");
    };
    assert!(
        why.starts_with(&format!("0 faces beneath {fonts}: ")),
        "{why}"
    );
}

/// Each kind a module of its own answers is reached through the one
/// dispatch, and its answer is the module's: a claim of each that cannot
/// hold here, failed with the module's reason -- where the machine the
/// test runs on decides the reason, failed all the same.
#[test]
fn the_kinds_of_the_daemon_s_own_modules_are_answered_through_the_dispatch() {
    for (kind, fields, why) in [
        (
            "memory-share",
            &["/nonexistent/size", "0", "1"][..],
            "/nonexistent/size cannot be read",
        ),
        (
            "capabilities",
            &["atomos-no-such.service", "0000000000000000"],
            "atomos-no-such.service",
        ),
        ("fully-named", &["host", "atomos-nobody", "invalid"], ""),
        ("sshd-reads", &["hostkey", "/atomos-nowhere"], ""),
        (
            "time-source-answers",
            &["atomos-nowhere.invalid"],
            "no status of the time service",
        ),
        (
            "link-held",
            &["atomos-none0", "carrier", "none"],
            "the kernel has no interface atomos-none0",
        ),
        (
            "kea-serves-not",
            &["atomos-none0"],
            "atomos-none0 is not there",
        ),
    ] {
        let answer = about(&claim(kind, fields));
        assert!(answer.fails(), "{kind} cannot hold here: {answer:?}");
        assert!(answer.detail().starts_with(why), "{kind}: {answer:?}");
    }
}
