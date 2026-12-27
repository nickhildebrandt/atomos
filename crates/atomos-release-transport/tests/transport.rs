// SPDX-License-Identifier: Apache-2.0

//! The release's transport on the signer's host (decision 0115 §2 as
//! amended on 2026-12-26): `atomos_release_transport`'s fetch and return
//! against a local SFTP server standing for the publishing builder's sshd
//! (`sftp -D`, served as `ci/jobs/sshd_config.d/atomos-release.conf`
//! serves it), on outboxes and exchanges of the tests' own; and the
//! program itself, its command line and its closure.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_release_record::exchange::{
    ANSWER, BUILD, COMMIT, REQUEST, REQUESTED, RETURNING, SIGNING, TAKEN,
};
use atomos_release_transport::command::carried;
use atomos_release_transport::{Builder, Fetched, Returned};
use atomos_syscall_process::locked::Locked;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// A commit, as Git names one.
const NAMED: &str = "0123456789abcdef0123456789abcdef01234567";

/// Another.
const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba98";

/// OpenSSH's SFTP server, which stands for the publishing builder's sshd's
/// `internal-sftp` (Debian's openssh-sftp-server; ci/tools.tsv).
const SFTP_SERVER: &str = "/usr/lib/openssh/sftp-server";

/// The program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-release-transport");

/// A publishing builder of the test's own: its outbox in `directory`,
/// served by a local SFTP server as the builder's sshd serves it.
fn builder_at(directory: &Path) -> (Builder, PathBuf) {
    let outbox = directory.join("builder-outbox");
    fs::create_dir_all(&outbox).expect("made");
    (
        Builder::Local {
            server: PathBuf::from(SFTP_SERVER),
            outbox: outbox.clone(),
        },
        outbox,
    )
}

/// A request of `commit` offered in `outbox` as the lane offers one, its
/// files `files` of the three a request holds.
fn offered(outbox: &Path, commit: &str, files: &[&str]) {
    let request = outbox.join(REQUEST);
    fs::create_dir_all(request.join(BUILD)).expect("made");
    for name in files {
        let bytes = match *name {
            "commit" => format!("{commit}\n"),
            "kind" => "sign-release\n".to_owned(),
            other => format!("{other} of {commit}\n"),
        };
        fs::write(request.join(name), bytes).expect("written");
    }
}

/// The names of the files beneath `directory`, by their paths in it, in
/// their order as bytes.
fn tree(directory: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut pending = vec![directory.to_owned()];
    while let Some(place) = pending.pop() {
        for entry in fs::read_dir(&place).expect("read") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                pending.push(path);
            } else {
                names.push(
                    path.strip_prefix(directory)
                        .expect("beneath")
                        .display()
                        .to_string(),
                );
            }
        }
    }
    names.sort();
    names
}

/// Verifies: REQ-SIGN-204. Technique: state transition. Oracle: the exchange
/// module's protocol.
#[test]
fn a_fetch_takes_a_whole_request_once_and_nothing_where_none_is_offered() {
    // State transitions of the builder's outbox and the signer's exchange
    // (decision 0115 §2 as amended 2026-12-26; the exchange module's
    // protocol): nothing offered -> Nothing, the exchange left as it was;
    // a whole request -> taken on the builder and moved whole into the
    // exchange as `request/`, which starts the signer; then busy while the
    // request is there; then, the request gone, nothing more to take.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (builder, outbox) = builder_at(directory.path());
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    assert_eq!(
        atomos_release_transport::fetch(&builder, &exchange, SystemTime::now()).expect("fetched"),
        Fetched::Nothing
    );
    assert_eq!(tree(&exchange), Vec::<String>::new());
    offered(&outbox, NAMED, &REQUESTED);
    assert_eq!(
        atomos_release_transport::fetch(&builder, &exchange, SystemTime::now()).expect("fetched"),
        Fetched::Request(NAMED.to_owned())
    );
    assert_eq!(
        tree(&exchange),
        [
            "request/build/SHA256SUMS",
            "request/build/provenance.json",
            "request/commit",
            "request/kind"
        ]
    );
    assert_eq!(
        fs::read_to_string(exchange.join("request/build/SHA256SUMS")).expect("read"),
        format!("build/SHA256SUMS of {NAMED}\n")
    );
    assert!(!outbox.join(REQUEST).exists());
    assert_eq!(
        tree(&outbox.join(TAKEN)),
        [
            "build/SHA256SUMS",
            "build/provenance.json",
            "commit",
            "kind"
        ]
    );
    for busy in [REQUEST, SIGNING, ANSWER, RETURNING] {
        let (_, other) = builder_at(&directory.path().join(busy));
        let here = directory.path().join(busy).join("exchange");
        fs::create_dir_all(here.join(busy)).expect("made");
        if busy == ANSWER || busy == RETURNING {
            fs::write(here.join(busy).join(COMMIT), format!("{NAMED}\n")).expect("written");
        }
        offered(&other, NAMED, &REQUESTED);
        let (local, _) = builder_at(&directory.path().join(busy));
        let fetched =
            atomos_release_transport::fetch(&local, &here, SystemTime::now()).expect("fetched");
        if busy == ANSWER || busy == RETURNING {
            // An answer, or a return left over, is returned first, and
            // then the request taken.
            assert_eq!(fetched, Fetched::Request(NAMED.to_owned()), "{busy}");
        } else {
            assert_eq!(fetched, Fetched::Busy, "{busy}");
            assert!(other.join(REQUEST).is_dir(), "{busy}");
        }
    }
}

/// The permission bits of `path`, without its file's type.
fn bits(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .expect("its metadata")
        .permissions()
        .mode()
        & 0o7777
}

/// Verifies: REQ-SIGN-204. Technique: partition. Oracle: the exchange's
/// modes (transport module) and sftp-server(8)'s `-u`.
#[test]
fn what_crosses_takes_the_modes_of_the_side_it_arrives_on() {
    // Partition of modes across the transport: the builder's files of a
    // request at 0600, as a builder may offer them -> the exchange's on the
    // signer's host (directories 0770 -- never 2770, a set-group-ID bit
    // the transport's unit refuses to set: the deployed pair, 2026-12-27 --,
    // files 0640), which the signer, of
    // the group alone, reads; an answer brought to the outbox -> made by
    // the builder's server under `-u 0007`, the group's to remove.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (builder, outbox) = builder_at(directory.path());
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    let all = REQUESTED;
    offered(&outbox, NAMED, &all);
    for name in all {
        fs::set_permissions(
            outbox.join(REQUEST).join(name),
            fs::Permissions::from_mode(0o600),
        )
        .expect("its mode");
    }
    assert_eq!(
        atomos_release_transport::fetch(&builder, &exchange, SystemTime::now()).expect("fetched"),
        Fetched::Request(NAMED.to_owned())
    );
    let request = exchange.join(REQUEST);
    assert_eq!(bits(&request), atomos_release_transport::FETCHED);
    assert_eq!(
        bits(&request.join(BUILD)),
        atomos_release_transport::FETCHED
    );
    assert_eq!(atomos_release_transport::FETCHED, 0o770);
    for name in all {
        assert_eq!(bits(&request.join(name)), 0o640, "{name}");
    }
    fs::remove_dir_all(&request).expect("signed");
    answered_in(&exchange, NAMED, &["SHA256SUMS"]);
    assert_eq!(
        atomos_release_transport::give_back(&builder, &exchange).expect("returned"),
        Returned::Answer(NAMED.to_owned())
    );
    assert_eq!(bits(&outbox.join(ANSWER)) & 0o070, 0o070);
}

/// Verifies: REQ-SIGN-204. Technique: state transition. Oracle: the
/// transport module's one-at-a-time rule (`flock(2)`).
#[test]
fn a_fetch_or_a_return_while_another_holds_the_exchange_does_nothing() {
    // State transition: the exchange's lock held by another -> a fetch and
    // a return each busy, the builder's request and the answer left as
    // they are; the lock let go -> the answer returned and the request
    // fetched.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (builder, outbox) = builder_at(directory.path());
    let exchange = directory.path().join("exchange");
    offered(&outbox, NAMED, &REQUESTED);
    answered_in(&exchange, OTHER, &["refused"]);
    let held =
        Locked::try_exclusive(fs::File::open(&exchange).expect("opened")).expect("the lock taken");
    assert_eq!(
        atomos_release_transport::fetch(&builder, &exchange, SystemTime::now()).expect("busy"),
        Fetched::Busy
    );
    assert_eq!(
        atomos_release_transport::give_back(&builder, &exchange).expect("busy"),
        Returned::Busy
    );
    assert!(outbox.join(REQUEST).is_dir());
    assert_eq!(tree(&exchange), ["answer/commit", "answer/refused"]);
    drop(held);
    assert_eq!(
        atomos_release_transport::fetch(&builder, &exchange, SystemTime::now()).expect("fetched"),
        Fetched::Request(NAMED.to_owned())
    );
    assert_eq!(tree(&outbox.join(ANSWER)), ["commit", "refused"]);
}

/// Verifies: REQ-SIGN-204. Technique: fault injection. Oracle: the owner's
/// rule (detect and warn, never self-repair).
#[test]
fn an_answer_that_names_no_commit_is_said_and_left_where_it_is() {
    // Fault injection: an answer of the signer's without its commit file,
    // and one whose commit is a link -> neither returned, the error naming
    // the answer and what to do, the answer left in place, nothing on the
    // builder.
    for linked in [false, true] {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (builder, outbox) = builder_at(directory.path());
        let exchange = directory.path().join("exchange");
        let answer = exchange.join(ANSWER);
        fs::create_dir_all(&answer).expect("made");
        fs::write(answer.join("refused"), "why\n").expect("written");
        if linked {
            let elsewhere = directory.path().join("elsewhere");
            fs::write(&elsewhere, format!("{NAMED}\n")).expect("written");
            std::os::unix::fs::symlink(&elsewhere, answer.join(COMMIT)).expect("linked");
        }
        let error =
            atomos_release_transport::give_back(&builder, &exchange).expect_err("uncommitted");
        assert!(
            atomos_error::said(&error).starts_with(&format!(
                "the signer's answer in {} names no commit, so the builder could not tell what it answers: the signer's unit's journal says why (atomos-release-sign.service); remove it to go on",
                exchange.join(RETURNING).display()
            )),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            exchange.join(RETURNING).join("refused").is_file(),
            "{linked}"
        );
        assert!(!outbox.join(ANSWER).exists(), "{linked}");
    }
}

/// Verifies: REQ-SIGN-204. Technique: fault injection. Oracle: the
/// transport module's protocol.
#[test]
fn a_part_left_as_a_file_gives_way_and_an_exchange_that_is_no_directory_is_said() {
    // Fault injection: a file where the request's part is made -> removed,
    // and the request fetched; an exchange that is a file, not a directory
    // -> the part that could not be made said, nothing taken on the
    // builder.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (builder, outbox) = builder_at(directory.path());
    let all = REQUESTED;
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    fs::write(exchange.join("request.part"), "left\n").expect("written");
    offered(&outbox, NAMED, &all);
    assert_eq!(
        atomos_release_transport::fetch(&builder, &exchange, SystemTime::now()).expect("fetched"),
        Fetched::Request(NAMED.to_owned())
    );
    let place = directory.path().join("other");
    let (builder, outbox) = builder_at(&place);
    let file = place.join("exchange");
    fs::write(&file, "no directory\n").expect("written");
    offered(&outbox, NAMED, &all);
    let error =
        atomos_release_transport::fetch(&builder, &file, SystemTime::now()).expect_err("unwritten");
    assert!(
        matches!(&error, atomos_release_transport::Error::Unwritten { path, .. } if *path == file.join("request.part")),
        "{}",
        atomos_error::said(&error)
    );
    assert!(outbox.join(REQUEST).is_dir());
}

/// Verifies: REQ-SIGN-204. Technique: inspection against the specification.
/// Oracle: `sshd_config(5)`, `ForceCommand`, and the transport's `SERVED`.
#[test]
fn the_builder_s_sshd_serves_the_transport_as_the_tests_local_server_does() {
    // The one server line, the builder's and the tests': the transport's
    // account is given internal-sftp alone, in the outbox, with the umask
    // and the requests `SERVED` names -- the ones every test here runs
    // against.
    let fragment = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../ci/jobs/sshd_config.d/atomos-release.conf"),
    )
    .expect("the fragment");
    let forced: Vec<&str> = fragment
        .lines()
        .filter_map(|line| line.trim().strip_prefix("ForceCommand "))
        .collect();
    assert_eq!(
        forced,
        [format!(
            "internal-sftp {} -d /outbox",
            atomos_release_transport::SERVED.join(" ")
        )]
    );
}

/// Verifies: REQ-SIGN-204. Technique: partition. Oracle: `exchange::REQUESTED`
/// and `exchange::is_commit`.
#[test]
fn a_partial_request_or_one_of_no_commit_is_refused_and_leaves_nothing_in_the_exchange() {
    // Partition of what a builder may offer: each of the three files
    // missing in turn, and a commit file that names no commit. Oracle: the
    // request's form (exchange::REQUESTED, exchange::is_commit).
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let all = REQUESTED;
    for missing in all {
        let place = directory.path().join(missing.replace('/', "-"));
        let (builder, outbox) = builder_at(&place);
        let exchange = place.join("exchange");
        fs::create_dir_all(&exchange).expect("made");
        let files: Vec<&str> = all.into_iter().filter(|name| *name != missing).collect();
        offered(&outbox, NAMED, &files);
        let error = atomos_release_transport::fetch(&builder, &exchange, SystemTime::now())
            .expect_err("partial");
        assert!(
            matches!(error, atomos_release_transport::Error::Partial { missing: said } if said == missing),
            "{missing}"
        );
        assert_eq!(tree(&exchange), Vec::<String>::new(), "{missing}");
    }
    let place = directory.path().join("uncommitted");
    let (builder, outbox) = builder_at(&place);
    let exchange = place.join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    offered(&outbox, "main", &all);
    let error = atomos_release_transport::fetch(&builder, &exchange, SystemTime::now())
        .expect_err("no commit");
    assert_eq!(
        atomos_error::said(&error),
        "the builder offered no request of a commit: the request names no commit"
    );
    assert_eq!(tree(&exchange), Vec::<String>::new());
}

/// An answer of the signer's to `commit` in `exchange`, its files `names`.
fn answered_in(exchange: &Path, commit: &str, names: &[&str]) {
    let answer = exchange.join(ANSWER);
    fs::create_dir_all(&answer).expect("made");
    fs::write(answer.join(COMMIT), format!("{commit}\n")).expect("written");
    for name in names {
        fs::write(answer.join(name), format!("{name}\n")).expect("written");
    }
}

/// Verifies: REQ-SIGN-204. Technique: state transition. Oracle: the exchange
/// module's protocol.
#[test]
fn a_return_brings_the_whole_answer_to_the_builder_and_clears_both_sides() {
    // State transition: answer here, request taken there -> the answer as
    // `answer/` in the builder's outbox, exactly its files and bytes; the
    // taken request removed there; the answer removed here. Then nothing
    // to return.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (builder, outbox) = builder_at(directory.path());
    let exchange = directory.path().join("exchange");
    offered(&outbox, NAMED, &REQUESTED);
    fs::create_dir_all(&exchange).expect("made");
    assert_eq!(
        atomos_release_transport::fetch(&builder, &exchange, SystemTime::now()).expect("fetched"),
        Fetched::Request(NAMED.to_owned())
    );
    fs::remove_dir_all(exchange.join(REQUEST)).expect("signed");
    let names = [
        "CHECKS.txt",
        "CHECKS.txt.sig",
        "SHA256SUMS",
        "SHA256SUMS.sig",
    ];
    answered_in(&exchange, NAMED, &names);
    assert_eq!(
        atomos_release_transport::give_back(&builder, &exchange).expect("returned"),
        Returned::Answer(NAMED.to_owned())
    );
    let mut expected: Vec<&str> = names.to_vec();
    expected.push(COMMIT);
    expected.sort_unstable();
    assert_eq!(tree(&outbox.join(ANSWER)), expected);
    assert_eq!(
        fs::read_to_string(outbox.join(ANSWER).join("SHA256SUMS.sig")).expect("read"),
        "SHA256SUMS.sig\n"
    );
    assert!(!outbox.join(TAKEN).exists());
    assert_eq!(tree(&exchange), Vec::<String>::new());
    assert_eq!(
        atomos_release_transport::give_back(&builder, &exchange).expect("nothing"),
        Returned::Nothing
    );
}

/// Verifies: REQ-SIGN-204. Technique: state transition, fault injection.
/// Oracle: the transport module's protocol.
#[test]
fn an_answer_that_cannot_be_returned_is_kept_and_returned_first_by_the_next_fetch() {
    // State transitions: a builder that cannot be reached -> sftp's
    // failure said, the answer kept as `returning/`; a reachable builder
    // -> the next fetch returns it before it takes anything. And an
    // answer holding a file no answer's name has is refused unsent.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (builder, outbox) = builder_at(directory.path());
    let unreachable = Builder::Local {
        server: directory.path().join("no-sftp-server"),
        outbox: outbox.clone(),
    };
    let exchange = directory.path().join("exchange");
    answered_in(&exchange, NAMED, &["refused"]);
    let error =
        atomos_release_transport::give_back(&unreachable, &exchange).expect_err("unreached");
    assert!(
        matches!(&error, atomos_release_transport::Error::Sftp { status, .. } if *status != 0),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(tree(&exchange), ["returning/commit", "returning/refused"]);
    assert_eq!(
        atomos_release_transport::fetch(&builder, &exchange, SystemTime::now()).expect("fetched"),
        Fetched::Nothing
    );
    assert_eq!(tree(&outbox.join(ANSWER)), ["commit", "refused"]);
    assert_eq!(tree(&exchange), Vec::<String>::new());

    answered_in(&exchange, NAMED, &["a b"]);
    let error = atomos_release_transport::give_back(&builder, &exchange).expect_err("unnamed");
    assert_eq!(
        atomos_error::said(&error),
        "the answer holds \"a b\", which is no file of an answer"
    );
}

/// Verifies: REQ-SIGN-204. Technique: state transition, boundary. Oracle:
/// the owner's rule (detect and warn, never self-repair) and the signer's
/// unit's two minutes.
#[test]
fn a_request_never_answered_is_said_at_its_bound_and_left_alone() {
    // State transitions of a request on the signer's host, as fetched
    // (`request/`: the signer did not start) and as the signer took it
    // (`signing/`: it stopped mid-way): younger than STALLED -> busy; at
    // STALLED -> said as stalled, naming the request and its age, and left
    // where it is; once removed by a person -> the builder's request is
    // fetched.
    for lying in [REQUEST, SIGNING] {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (builder, outbox) = builder_at(directory.path());
        let exchange = directory.path().join("exchange");
        fs::create_dir_all(exchange.join(lying)).expect("made");
        offered(&outbox, NAMED, &REQUESTED);
        let taken = fs::metadata(exchange.join(lying))
            .and_then(|metadata| metadata.modified())
            .expect("its time");
        assert_eq!(
            atomos_release_transport::fetch(
                &builder,
                &exchange,
                taken + atomos_release_transport::STALLED - Duration::from_secs(1)
            )
            .expect("busy"),
            Fetched::Busy,
            "{lying}"
        );
        let error = atomos_release_transport::fetch(
            &builder,
            &exchange,
            taken + atomos_release_transport::STALLED,
        )
        .expect_err("stalled");
        assert_eq!(
            atomos_error::said(&error),
            format!(
                "a request has lain in {} for 600 s and was never answered: the signer's unit's journal says why (atomos-release-sign.service); remove it to go on",
                exchange.join(lying).display()
            )
        );
        assert!(exchange.join(lying).is_dir());
        assert!(outbox.join(REQUEST).is_dir());
        fs::remove_dir_all(exchange.join(lying)).expect("removed by a person");
        assert_eq!(
            atomos_release_transport::fetch(&builder, &exchange, SystemTime::now())
                .expect("fetched"),
            Fetched::Request(NAMED.to_owned())
        );
    }
}

/// Verifies: REQ-SIGN-204. Technique: specification. Oracle: `ssh_config(5)`.
#[test]
fn sftp_is_asked_with_the_builder_held_to_its_key_and_no_one_asked_anything() {
    // Specification of the remote connection (ssh_config(5)): batch mode,
    // the builder held to the known hosts given, the transport's key alone,
    // a connection's bound, and the destination after `--`.
    let builder = Builder::Remote {
        destination: "atomos-release-transport@builder".to_owned(),
        identity: PathBuf::from("/run/credentials/key"),
        known_hosts: PathBuf::from("/etc/atomos/release-known-hosts"),
    };
    let said = builder.sftp("ls\n", Path::new("/var/lib/x")).said();
    assert_eq!(
        said,
        "sftp -b - -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/atomos/release-known-hosts -o IdentitiesOnly=yes -o IdentityFile=/run/credentials/key -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -- atomos-release-transport@builder"
    );
}

/// Verifies: REQ-SIGN-204. Technique: state transition. Oracle: the
/// program's words for each carry, and the transport's protocol.
#[test]
fn each_carry_says_what_it_did() {
    // State transitions of one exchange, each a fetch or a return through
    // the command's own words: nothing offered, nothing to return; a
    // request offered -> fetched; fetched again while it is there -> busy;
    // its answer -> returned; the exchange held by another -> busy.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (builder, outbox) = builder_at(directory.path());
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    let carry =
        |returns: bool| carried(&builder, returns, &exchange, SystemTime::now()).expect("carried");
    assert_eq!(carry(true), "no answer to return");
    assert_eq!(carry(false), "the builder offers no request");
    offered(&outbox, NAMED, &REQUESTED);
    assert_eq!(carry(false), format!("fetched the request of {NAMED}"));
    assert_eq!(
        carry(false),
        "the last request is still being signed, or another fetch or a return holds the exchange"
    );
    fs::remove_dir_all(exchange.join(REQUEST)).expect("signed");
    fs::create_dir_all(exchange.join(ANSWER)).expect("made");
    fs::write(exchange.join(ANSWER).join(COMMIT), format!("{NAMED}\n")).expect("written");
    let held =
        Locked::try_exclusive(fs::File::open(&exchange).expect("opened")).expect("the lock taken");
    assert_eq!(carry(true), "a fetch or another return holds the exchange");
    drop(held);
    assert_eq!(carry(true), format!("returned the answer to {NAMED}"));
}

/// Verifies: REQ-SIGN-204. Technique: partition of the program's
/// surroundings. Oracle: the program's documented exit statuses (0 done,
/// 1 failed, 3 usage).
#[test]
fn the_program_says_what_it_did_and_ends_with_its_status() {
    // Partition: `--version`; a usage error; a return with nothing to
    // return; a fetch from a builder that cannot be reached -- a key, known
    // hosts and an address that are none -- into an exchange that is not
    // there, and one into an exchange that is: failed, and why.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let run = |words: &[&str]| {
        let said = Run::new(PROGRAM)
            .args(words)
            .timeout(Timeout::Answer)
            .output()
            .expect("the program ran");
        (
            said.status.code(),
            String::from_utf8_lossy(&said.stdout).into_owned(),
            String::from_utf8_lossy(&said.stderr).into_owned(),
        )
    };
    let (status, version, _) = run(&["--version"]);
    assert_eq!(status, Some(0));
    assert!(
        version.starts_with("atomos-release-transport "),
        "{version}"
    );
    let (status, _, errors) = run(&["sign"]);
    assert_eq!(status, Some(3));
    assert!(
        errors.contains("usage: atomos-release-transport fetch|return"),
        "{errors}"
    );
    // A return with nothing to return reaches no builder: done, said.
    let empty = directory.path().join("exchange");
    fs::create_dir_all(&empty).expect("made");
    let (status, _, errors) = run(&[
        "return",
        "--identity",
        "/nonexistent/key",
        "--known-hosts",
        "/nonexistent/known_hosts",
        "atomos-release-transport@builder.invalid",
        &empty.display().to_string(),
    ]);
    assert_eq!(status, Some(0), "{errors}");
    assert_eq!(errors, "atomos-release-transport: no answer to return\n");
    let exchange = directory.path().join("nowhere").display().to_string();
    let (status, _, errors) = run(&[
        "fetch",
        "--identity",
        "/nonexistent/key",
        "--known-hosts",
        "/nonexistent/known_hosts",
        "atomos-release-transport@builder.invalid",
        &exchange,
    ]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(errors.starts_with("atomos-release-transport: "), "{errors}");
    // A fetch into an exchange that is there, from a host of the reserved
    // `.invalid` domain (RFC 6761), which no resolver answers: sftp fails at
    // once, without a network, and its status is named; nothing is taken.
    let (status, _, errors) = run(&[
        "fetch",
        "--identity",
        "/nonexistent/key",
        "--known-hosts",
        "/nonexistent/known_hosts",
        "atomos-release-transport@builder.invalid",
        &empty.display().to_string(),
    ]);
    assert_eq!(status, Some(1), "{errors}");
    assert!(errors.contains("sftp ended with status "), "{errors}");
    assert!(!empty.join("request").exists());
}

/// Verifies: REQ-SIGN-207. Technique: exhaustive. Oracle: cargo tree's
/// resolve of the transport alone.
#[test]
fn the_transport_s_dependency_closure_is_the_golden_list() {
    // Specification (the coordinator's ruling of 2026-12-27 on review 1,
    // item 4 (a)): the program that runs on the key's host beside the
    // signer builds on a small, named closure, nothing of the CI's driver;
    // any crate it comes to link is a reviewed change of this list. Oracle:
    // `cargo tree`'s resolve of the transport alone, the normal
    // dependencies, for the target the signer's host runs. Blessed by
    // ATOMOS_BLESS=1.
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let said = Run::new(env!("CARGO"))
        .args([
            "tree",
            "--locked",
            "--offline",
            "--package",
            "atomos-release-transport",
            "--edges",
            "normal",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--prefix",
            "none",
            "--format",
            "{p}",
            "--manifest-path",
        ])
        .args([manifest.join("../../Cargo.toml")])
        .timeout(Timeout::Build)
        .output()
        .expect("cargo ran");
    assert!(
        said.status.success(),
        "{}",
        String::from_utf8_lossy(&said.stderr)
    );
    let closure: std::collections::BTreeSet<String> = String::from_utf8_lossy(&said.stdout)
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            Some(format!(
                "{} {}",
                words.next()?,
                words.next()?.strip_prefix('v')?
            ))
        })
        .collect();
    let listed: String = closure.iter().fold(String::new(), |mut listed, name| {
        listed.push_str(name);
        listed.push('\n');
        listed
    });
    assert!(
        !listed.contains("atomos-ci ") && !listed.contains("atomos-cryptography "),
        "nothing of the driver and no key's cryptography: {listed}"
    );
    let golden = manifest.join("tests/golden/closure/closure.txt");
    if atomos_testkit::golden::Mode::asked().blesses() {
        fs::create_dir_all(golden.parent().expect("a directory")).expect("made");
        fs::write(&golden, &listed).expect("blessed");
    }
    assert_eq!(
        fs::read_to_string(&golden).unwrap_or_default(),
        listed,
        "{}: ATOMOS_BLESS=1 writes it",
        golden.display()
    );
}
