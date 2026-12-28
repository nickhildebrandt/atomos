// SPDX-License-Identifier: Apache-2.0

//! The release's steps the CI's driver takes itself (decision 0115 as
//! amended on 2026-12-24 and 2026-12-28, D-20261224-0010,
//! D-20261227-1526-9), on build directories, repositories and outboxes of
//! the tests' own: the lane on the publishing builder
//! (`atomos_ci::release::lane`), which checks the one build against its
//! commit and the repository, writes its request into the outbox for the
//! owner to carry, takes the answer he carries back by the verifier it is
//! given -- here stand-ins for `atomos-release-signer verify`, whose own
//! tests and the end to end are in atomos-release-signer's -- and lays the
//! signed release out; and two builds of one machine compared (`release
//! compare`), a test of repeatability.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_ci::process::Program;
use atomos_ci::release::compare::{Disagreement, Refusal as Differing, compared};
use atomos_ci::release::evidence::{REFUSAL, Report};
use atomos_ci::release::held::{FEATURES, Held, signable};
use atomos_ci::release::lane::{self, Asked, Outcome, RELEASE, Refusal};
use atomos_release_record::checks::CHECKS;
use atomos_release_record::exchange::{
    ANSWER, BUILD, COMMIT, KIND, LONGEST_FILE, REQUEST, Request, Unreleased,
};
use atomos_release_record::provenance::{Made, STATEMENT_FILE, Side, Statement, Unattested};
use atomos_release_record::sums::{Digest, Entry, SUMS, Sums};
use atomos_syscall_process::supervision::Stop;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

const PACKAGE: &str = "atomos_0.1.0~nightly.20261222-1_amd64.deb";
const BILL: &str = "atomos-0.1.0-nightly.20261222.cdx.json";
const A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
/// The lock list of the tests' repository, and its SHA-256 (FIPS 180-4's,
/// computed apart from the code under test): what the release's statement
/// must name.
const LOCK: &str = "# the lock list of the tests' repository\nversion = 4\n";
const L: &str = "095b65218926cf8aaad877d1048146b809a2b9b245f656ec4a03bdbef6385f59";

/// The version the tests' repository makes: its workspace's, a nightly of
/// its commit's day.
const VERSION: &str = "0.1.0-nightly.20261222";

/// A commit, as Git names one, for the tests that ask no repository.
const NAMED: &str = "0123456789abcdef0123456789abcdef01234567";

/// Another.
const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba98";

/// A program run to its end, which must succeed: what it said.
fn succeeded(program: &str, arguments: &[&str], directory: &Path) -> String {
    let said = Run::new(program)
        .args(arguments)
        .current_dir(directory)
        .env("GIT_AUTHOR_NAME", "atomos")
        .env("GIT_AUTHOR_EMAIL", "tests@atomos.invalid")
        .env("GIT_COMMITTER_NAME", "atomos")
        .env("GIT_COMMITTER_EMAIL", "tests@atomos.invalid")
        .env("GIT_AUTHOR_DATE", "2026-12-22T10:00:00Z")
        .env("GIT_COMMITTER_DATE", "2026-12-22T10:00:00Z")
        .timeout(Timeout::Answer)
        .output()
        .expect("it ran");
    assert!(
        said.status.success(),
        "{program} {arguments:?}: {}",
        String::from_utf8_lossy(&said.stderr)
    );
    String::from_utf8_lossy(&said.stdout).trim().to_owned()
}

/// A repository of one commit, of the workspace version 0.1.0 and the lock
/// list [`LOCK`], holding the generator's file `features` where one is
/// given: its root, and the commit.
fn repository(directory: &Path, features: Option<&str>) -> (PathBuf, String) {
    let root = directory.join("repository");
    fs::create_dir_all(&root).expect("made");
    atomos_testkit::repository::made(&root, &["--initial-branch=main"]);
    fs::write(root.join("README.md"), "atomos\n").expect("written");
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"0.1.0\"\n",
    )
    .expect("written");
    fs::write(root.join("Cargo.lock"), LOCK).expect("written");
    if let Some(features) = features {
        let path = root.join(FEATURES);
        fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        fs::write(path, features).expect("written");
    }
    succeeded("git", &["add", "--all"], &root);
    succeeded(
        "git",
        &["commit", "--quiet", "--message", "the commit"],
        &root,
    );
    let commit = succeeded("git", &["rev-parse", "HEAD"], &root);
    (root, commit)
}

/// The generator's file with the release set as a root.
const ROOTED: &str =
    "inputs\t0123456789abcdef\nworkspace\tserde 1.0.0\tstd\nrelease\tserde 1.0.0\tstd\n";

/// The entries `pairs` name.
fn entries(pairs: &[(&str, &str)]) -> Vec<Entry> {
    pairs
        .iter()
        .map(|(name, digest)| Entry {
            name: (*name).to_owned(),
            digest: Digest::of_text(digest).expect("a digest"),
        })
        .collect()
}

/// `listed` in a list's form: in the order of their names.
fn listing(listed: &[Entry]) -> Vec<u8> {
    let mut listed = listed.to_vec();
    listed.sort();
    listed
        .iter()
        .flat_map(|entry| [entry.digest.as_str(), "  ", &entry.name, "\n"])
        .collect::<String>()
        .into_bytes()
}

/// The stage-3 run the release VM's statements name.
const RUN: &str = "stage3-run-1";

/// The release VM's host: its build packages, in the reference
/// surroundings, what stage-3 run [`RUN`] tested.
const RELEASE_VM: &str = "atomos-build4";

/// A build's directory: its list of `listed` and its statement, by `host`,
/// of `commit`. The release VM packages in the reference surroundings what
/// stage-3 run [`RUN`] tested; every other host rebuilds in the changed
/// ones and names no run, as `release build` makes them.
fn builder(directory: &Path, host: &str, commit: &str, listed: &[Entry]) -> PathBuf {
    let place = directory.join(host);
    fs::create_dir_all(&place).expect("made");
    fs::write(place.join(SUMS), listing(listed)).expect("written");
    let mut sorted = listed.to_vec();
    sorted.sort();
    let release = host == RELEASE_VM;
    let statement = Statement::of(
        &Made {
            commit: commit.to_owned(),
            version: VERSION.to_owned(),
            epoch: 1_766_397_600,
            lock: Digest::of_text(L).expect("a digest"),
            toolchain: vec!["rustc 1.99.0".to_owned()],
            environment: if release { "reference" } else { "changed" }.to_owned(),
            surroundings: Vec::new(),
            tested_by: release.then(|| RUN.to_owned()),
            host: host.to_owned(),
            invocation: "test".to_owned(),
            times: (
                jiff::Timestamp::from_second(1).expect("a second"),
                jiff::Timestamp::from_second(2).expect("a second"),
            ),
        },
        &sorted,
    );
    fs::write(place.join(STATEMENT_FILE), statement.written()).expect("written");
    place
}

/// The release VM's build of `commit`, in `directory`: what is signed.
fn release_build(directory: &Path, commit: &str, listed: &[Entry]) -> PathBuf {
    builder(directory, RELEASE_VM, commit, listed)
}

/// The statement of the build in `directory` changed by `change` and
/// written back as a builder writes one.
fn restated(directory: &Path, change: impl FnOnce(&mut Statement)) {
    let path = directory.join(STATEMENT_FILE);
    let mut said = Statement::read(&fs::read_to_string(&path).expect("read")).expect("a statement");
    change(&mut said);
    fs::write(path, said.written()).expect("written");
}

/// A run of the lane on the release build `build` of `commit`, its outbox
/// `outbox`, its answers taken by `verifier`.
fn outcome_of(
    root: &Path,
    (commit, build): (&str, &Path),
    outbox: &Path,
    verifier: Program,
) -> Result<Outcome, lane::Error> {
    fs::create_dir_all(outbox).expect("made");
    lane::request(&Asked {
        root,
        keys: &root.join("docs"),
        revision: commit,
        build,
        outbox,
        verifier,
    })
}

/// A run of the lane, which reaches no answer: its verifier is none.
fn run(root: &Path, commit: &str, build: &Path, outbox: &Path) -> Outcome {
    outcome_of(
        root,
        (commit, build),
        outbox,
        Program::new("/nonexistent/verifier"),
    )
    .expect("the outbox is writable")
}

/// The permissions of `path`.
fn mode(path: &Path) -> u32 {
    std::os::unix::fs::PermissionsExt::mode(&fs::metadata(path).expect("there").permissions())
        & 0o7777
}

/// The names of the files in `directory`, in their order as bytes.
fn names_in(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .expect("read")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// The release VM's build of `commit` in `directory` whose artefacts are
/// `files`, each a name and its bytes, listed by the SHA-256 of their
/// bytes (the driver's one, held to FIPS 180-4's vectors in its own
/// tests) -- as `release build` lists what it packaged.
fn packaged(directory: &Path, commit: &str, files: &[(&str, &[u8])]) -> PathBuf {
    let place = directory.join(RELEASE_VM);
    fs::create_dir_all(&place).expect("made");
    let listed: Vec<Entry> = files
        .iter()
        .map(|(name, bytes)| {
            fs::write(place.join(name), bytes).expect("written");
            Entry {
                name: (*name).to_owned(),
                digest: Digest::of_text(&atomos_ci::digest::of_bytes(bytes)).expect("a digest"),
            }
        })
        .collect();
    release_build(directory, commit, &listed)
}

/// The files of an answer to `commit` as the signer writes one -- the
/// list, CHECKS.txt, the statement as the release VM's, the list's and
/// CHECKS.txt's signatures -- in `outbox`, their bytes stand-ins the
/// verifier stand-in takes; each name and its bytes.
fn answered(outbox: &Path, commit: &str) -> Vec<(String, Vec<u8>)> {
    let answer = outbox.join(ANSWER);
    fs::create_dir_all(&answer).expect("made");
    fs::write(answer.join(COMMIT), format!("{commit}\n")).expect("written");
    let files: Vec<(String, Vec<u8>)> = [
        SUMS.to_owned(),
        CHECKS.to_owned(),
        format!("provenance.{RELEASE_VM}.json"),
        format!("{SUMS}.sig"),
        format!("{CHECKS}.sig"),
    ]
    .into_iter()
    .map(|name| {
        let bytes = format!("the answer's {name}\n").into_bytes();
        fs::write(answer.join(&name), &bytes).expect("written");
        (name, bytes)
    })
    .collect();
    files
}

/// A verifier stand-in in `directory`, named `name`: a program that says
/// `line` on its standard error and ends with `status`, as the signer's
/// `verify` says its verdict.
fn verifier(directory: &Path, name: &str, line: &str, status: u8) -> Program {
    let path = directory.join(name);
    atomos_testkit::executable::write(
        &path,
        format!("#!/bin/sh\necho '{line}' >&2\nexit {status}\n"),
        0o755,
    );
    Program::new(path)
}

/// Verifies: REQ-SIGN-205. Technique: state transition. Oracle: the lane
/// module's protocol.
#[test]
fn a_release_build_that_attests_its_commit_is_asked_for_whole_and_waits_as_long_as_its_request_stands()
 {
    // State transitions of a request (decision 0115 as amended 2026-12-28;
    // the lane module's protocol): none -> requested -> waiting, run after
    // run, for as long as the request stands, since a person carries it
    // whenever he comes to. Oracle: the outbox's documented form -- the
    // kind, the commit and the build's list and statement as the build
    // wrote them, directories 0755 and files 0644 whatever the lane's
    // mask, readable by whoever the owner copies them as.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = release_build(directory.path(), &commit, &entries(&[(PACKAGE, A)]));
    let outbox = directory.path().join("outbox");
    let request = outbox.join(REQUEST);
    assert!(
        matches!(run(&root, &commit, &build, &outbox), Outcome::Requested(path) if path == request)
    );
    assert_eq!(
        fs::read_to_string(request.join(COMMIT)).expect("read"),
        format!("{commit}\n")
    );
    assert_eq!(
        fs::read_to_string(request.join(KIND)).expect("read"),
        format!("{}\n", Request::SIGN_RELEASE)
    );
    for name in [SUMS, STATEMENT_FILE] {
        assert_eq!(
            fs::read(request.join(BUILD).join(name)).expect("read"),
            fs::read(build.join(name)).expect("read"),
            "{name}"
        );
    }
    assert_eq!(names_in(&outbox), [REQUEST]);
    for directory in [request.clone(), request.join(BUILD)] {
        assert_eq!(mode(&directory), 0o755, "{}", directory.display());
    }
    for file in [
        request.join(KIND),
        request.join(COMMIT),
        request.join(BUILD).join(SUMS),
        request.join(BUILD).join(STATEMENT_FILE),
    ] {
        assert_eq!(mode(&file), 0o644, "{}", file.display());
    }
    let made = fs::read(request.join(BUILD).join(STATEMENT_FILE)).expect("read");
    for _ in 0..3 {
        assert!(
            matches!(run(&root, &commit, &build, &outbox), Outcome::Waiting(path) if path == request)
        );
    }
    assert_eq!(
        fs::read(request.join(BUILD).join(STATEMENT_FILE)).expect("read"),
        made,
        "the request that stands is the one made"
    );
}

/// Verifies: REQ-SIGN-205. Technique: state partition. Oracle: the lane
/// module's protocol.
#[test]
fn a_request_of_another_commit_or_an_answer_of_none_gives_way_to_the_new_request() {
    // State partition of the outbox a new commit meets: a request of
    // another commit, an answer that names no commit, and a part a run left
    // half made; each is replaced or removed, and the request is of the
    // new commit.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = release_build(directory.path(), &commit, &entries(&[(PACKAGE, A)]));
    let outbox = directory.path().join("outbox");
    for (name, said) in [
        (REQUEST, format!("{OTHER}\n")),
        (ANSWER, "stale\n".to_owned()),
        ("request.part", format!("{commit}\n")),
    ] {
        fs::create_dir_all(outbox.join(name)).expect("made");
        fs::write(outbox.join(name).join(COMMIT), said).expect("written");
    }
    assert!(matches!(
        run(&root, &commit, &build, &outbox),
        Outcome::Requested(_)
    ));
    assert_eq!(
        fs::read_to_string(outbox.join(REQUEST).join(COMMIT)).expect("read"),
        format!("{commit}\n")
    );
    assert_eq!(names_in(&outbox), [REQUEST]);
    // And where a file of no request or answer stands at either name: it
    // gives way too.
    fs::remove_dir_all(outbox.join(REQUEST)).expect("removed");
    fs::write(outbox.join(ANSWER), "no answer\n").expect("written");
    fs::write(outbox.join(REQUEST), "no request\n").expect("written");
    assert!(matches!(
        run(&root, &commit, &build, &outbox),
        Outcome::Requested(_)
    ));
    assert_eq!(names_in(&outbox), [REQUEST]);
    assert!(outbox.join(REQUEST).join(COMMIT).is_file());
}

/// Verifies: REQ-SIGN-205. Technique: state partition. Oracle: the lane
/// module's protocol -- no signature the owner carried back is removed.
#[test]
fn an_answer_of_another_commit_not_laid_out_stands_and_no_new_request_is_made_over_it() {
    // State partition: the answer in the outbox is of another commit -- a
    // signature carried back while a newer build came, or a refusal -- and
    // not laid out. The lane run for the new commit keeps it, writes no
    // request, and names the commit it answers; once its release is laid
    // out it gives way.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = release_build(directory.path(), &commit, &entries(&[(PACKAGE, A)]));
    let outbox = directory.path().join("outbox");
    fs::create_dir_all(outbox.join(ANSWER)).expect("made");
    fs::write(outbox.join(ANSWER).join(COMMIT), format!("{OTHER}\n")).expect("written");
    fs::write(outbox.join(ANSWER).join(SUMS), "the other's list\n").expect("written");
    for _ in 0..2 {
        let outcome = run(&root, &commit, &build, &outbox);
        assert!(
            matches!(&outcome, Outcome::Refused(Refusal::Stale { answered }) if answered == OTHER),
            "{outcome:?}"
        );
        assert_eq!(names_in(&outbox), [ANSWER]);
        assert_eq!(
            fs::read_to_string(outbox.join(ANSWER).join(SUMS)).expect("read"),
            "the other's list\n"
        );
    }
    // Laid out -- its signatures the release's in the outbox -- it gives
    // way: the request of the new commit is made, the release stays.
    fs::create_dir_all(outbox.join(RELEASE)).expect("made");
    for name in [format!("{SUMS}.sig"), format!("{CHECKS}.sig")] {
        fs::write(outbox.join(ANSWER).join(&name), "the other's signature\n").expect("written");
        fs::write(outbox.join(RELEASE).join(&name), "the other's signature\n").expect("written");
    }
    assert!(matches!(
        run(&root, &commit, &build, &outbox),
        Outcome::Requested(_)
    ));
    assert_eq!(names_in(&outbox), [RELEASE, REQUEST]);
}

/// Verifies: REQ-SIGN-205. Technique: partition of the verifier's status.
/// Oracle: the verifier's documented exit statuses.
#[test]
fn an_answer_to_the_commit_is_taken_by_what_its_verifier_says() {
    // Partition of the verifier's status (the signer's `verify`: 0
    // verified, 1 rejected, anything else no verdict): signed and laid out,
    // refused with the last line it said, and an error naming the status.
    // Stand-ins written by the test. A verifier that cannot be started is
    // an error. Only a verified answer lays anything out.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = packaged(directory.path(), &commit, &[(PACKAGE, b"the package\n")]);
    let outbox = directory.path().join("outbox");
    answered(&outbox, &commit);
    let with = |verifier| outcome_of(&root, (&commit, &build), &outbox, verifier);
    let rejected = with(verifier(
        directory.path(),
        "rejects",
        "atomos-release-signer: the signature of SHA256SUMS does not verify",
        1,
    ));
    assert!(
        matches!(&rejected, Ok(Outcome::Refused(Refusal::Rejected(said)))
            if said == "atomos-release-signer: the signature of SHA256SUMS does not verify"),
        "{rejected:?}"
    );
    let error =
        with(verifier(directory.path(), "undecided", "no verdict", 2)).expect_err("no verdict");
    assert!(
        matches!(&error, lane::Error::Verifier { status: 2, said } if said == "no verdict"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(matches!(
        with(Program::new("/nonexistent/verifier")),
        Err(lane::Error::Program(_))
    ));
    assert!(!outbox.join(RELEASE).exists());
    assert_eq!(names_in(&outbox), [ANSWER], "no part is left");
    assert!(matches!(
        with(verifier(directory.path(), "verifies", "verified", 0)),
        Ok(Outcome::Signed(release)) if release == outbox.join(RELEASE)
    ));
}

/// Verifies: REQ-SIGN-205, REQ-SIGN-218. Technique: state transition,
/// specification. Oracle: the lane module's documented outbox -- the release laid out
/// whole, the build's artefacts byte for byte and the answer's files and
/// signatures, readable by all -- and the SHA-256 of each laid-out copy.
#[test]
fn a_verified_answer_lays_the_signed_release_out_whole_and_the_request_answered_goes() {
    // State transitions: requested -> answered (the owner carried the
    // answer back) -> signed and laid out, the request removed; asked
    // again, the same answer lays the same release out again, whole.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = packaged(
        directory.path(),
        &commit,
        &[(PACKAGE, b"the package\n"), (BILL, b"{\"bill\": 1}\n")],
    );
    let outbox = directory.path().join("outbox");
    assert!(matches!(
        run(&root, &commit, &build, &outbox),
        Outcome::Requested(_)
    ));
    let files = answered(&outbox, &commit);
    let verifies = verifier(directory.path(), "verifies", "verified", 0);
    for _ in 0..2 {
        let outcome = outcome_of(&root, (&commit, &build), &outbox, verifies.clone());
        let Ok(Outcome::Signed(release)) = outcome else {
            panic!("not laid out: {outcome:?}");
        };
        assert_eq!(release, outbox.join(RELEASE));
        let mut expected: Vec<String> = files.iter().map(|(name, _)| name.clone()).collect();
        expected.extend([PACKAGE.to_owned(), BILL.to_owned()]);
        expected.sort();
        assert_eq!(names_in(&release), expected);
        for name in [PACKAGE, BILL] {
            assert_eq!(
                fs::read(release.join(name)).expect("read"),
                fs::read(build.join(name)).expect("read"),
                "{name}"
            );
        }
        for (name, bytes) in &files {
            assert_eq!(
                &fs::read(release.join(name)).expect("read"),
                bytes,
                "{name}"
            );
        }
        assert_eq!(mode(&release), 0o755);
        for name in names_in(&release) {
            assert_eq!(mode(&release.join(&name)), 0o644, "{name}");
        }
        // The SHA-256 of each laid-out artefact, as read back, is the
        // build's list.
        let laid: Vec<Entry> = [BILL, PACKAGE]
            .iter()
            .map(|name| {
                let digest = atomos_ci::digest::of_file(&release.join(name)).expect("read");
                Entry {
                    name: (*name).to_owned(),
                    digest: Digest::of_text(&digest).expect("a digest"),
                }
            })
            .collect();
        assert_eq!(
            Sums::of(laid).expect("a list").bytes(),
            fs::read(build.join(SUMS)).expect("read")
        );
        assert_eq!(names_in(&outbox), [ANSWER, RELEASE]);
    }
}

/// Verifies: REQ-SIGN-205, REQ-SIGN-218. Technique: fault injection, one at
/// a time. Oracle: the lane module's protocol -- nothing laid out that is
/// not whole and the signed one.
#[test]
fn a_release_whose_artefact_changed_or_whose_answer_lacks_a_file_is_not_laid_out() {
    // Faults after the answer was verified: an artefact of the build
    // changed since it was asked about (its list unchanged), and an answer
    // without one of its files. Each refused, nothing laid out and no part
    // left, the request standing.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = packaged(directory.path(), &commit, &[(PACKAGE, b"the package\n")]);
    let outbox = directory.path().join("outbox");
    assert!(matches!(
        run(&root, &commit, &build, &outbox),
        Outcome::Requested(_)
    ));
    answered(&outbox, &commit);
    let verifies = verifier(directory.path(), "verifies", "verified", 0);
    fs::write(build.join(PACKAGE), b"another package\n").expect("written");
    let outcome = outcome_of(&root, (&commit, &build), &outbox, verifies.clone());
    assert!(
        matches!(&outcome, Ok(Outcome::Refused(Refusal::Altered { said })) if said.ends_with(PACKAGE)),
        "{outcome:?}"
    );
    assert_eq!(names_in(&outbox), [ANSWER, REQUEST]);
    fs::write(build.join(PACKAGE), b"the package\n").expect("written");
    fs::remove_file(outbox.join(ANSWER).join(format!("{CHECKS}.sig"))).expect("removed");
    let outcome = outcome_of(&root, (&commit, &build), &outbox, verifies);
    assert!(
        matches!(&outcome, Ok(Outcome::Refused(Refusal::Rejected(said))) if said.contains("CHECKS.txt.sig could not be read")),
        "{outcome:?}"
    );
    assert_eq!(names_in(&outbox), [ANSWER, REQUEST]);
}

/// Verifies: REQ-SIGN-205, REQ-SIGN-218. Technique: fault injection.
/// Oracle: the lane module's protocol -- what is laid out is the very bytes
/// the verifier checked.
#[test]
fn an_answer_changed_while_it_is_verified_lays_out_the_bytes_verified() {
    // Fault injection: the outbox's answer is written again while the
    // verifier runs, as a second copy the owner moves in would. The
    // verifier is handed the lane's own copy of the answer, and the release
    // laid out holds the bytes it was handed, not the ones written since.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = packaged(directory.path(), &commit, &[(PACKAGE, b"the package\n")]);
    let outbox = directory.path().join("outbox");
    assert!(matches!(
        run(&root, &commit, &build, &outbox),
        Outcome::Requested(_)
    ));
    let files = answered(&outbox, &commit);
    let path = directory.path().join("verifies-meanwhile");
    let sums = outbox.join(ANSWER).join(SUMS);
    atomos_testkit::executable::write(
        &path,
        format!(
            "#!/bin/sh\n[ \"$2\" = '{}' ] || exit 9\necho 'another list' > '{}'\nexit 0\n",
            outbox.join("release.part").display(),
            sums.display()
        ),
        0o755,
    );
    let outcome = outcome_of(&root, (&commit, &build), &outbox, Program::new(&path));
    let Ok(Outcome::Signed(release)) = outcome else {
        panic!("not laid out: {outcome:?}");
    };
    assert_eq!(
        fs::read_to_string(&sums).expect("read"),
        "another list\n",
        "the stand-in wrote the outbox's answer again"
    );
    for (name, bytes) in &files {
        assert_eq!(
            &fs::read(release.join(name)).expect("read"),
            bytes,
            "{name}"
        );
    }
    assert!(
        !release.join(COMMIT).exists(),
        "the answer's commit is no file of the release"
    );
}

/// Verifies: REQ-SIGN-205. Technique: state partition -- the checkout the
/// lane runs in: at another commit, a tracked file changed, a file added.
/// Oracle: decision 0115 as amended 2026-12-28 -- an answer is checked by
/// the release signer and the public half of the commit it answers.
#[test]
fn an_answer_is_checked_only_in_a_checkout_that_is_its_commit_as_it_is() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = packaged(directory.path(), &commit, &[(PACKAGE, b"the package\n")]);
    let outbox = directory.path().join("outbox");
    assert!(matches!(
        run(&root, &commit, &build, &outbox),
        Outcome::Requested(_)
    ));
    answered(&outbox, &commit);
    let verifies = verifier(directory.path(), "verifies", "verified", 0);
    let with = || outcome_of(&root, (&commit, &build), &outbox, verifies.clone());
    // A tracked file changed, then a file added: refused, the answer kept.
    fs::write(root.join("README.md"), "atomos, changed\n").expect("written");
    let outcome = with();
    assert!(
        matches!(&outcome, Ok(Outcome::Refused(Refusal::Changed { said })) if said.ends_with("README.md")),
        "{outcome:?}"
    );
    succeeded("git", &["checkout", "--quiet", "--", "README.md"], &root);
    fs::write(root.join("added.rs"), "// added\n").expect("written");
    let outcome = with();
    assert!(
        matches!(&outcome, Ok(Outcome::Refused(Refusal::Changed { said })) if said.ends_with("added.rs")),
        "{outcome:?}"
    );
    fs::remove_file(root.join("added.rs")).expect("removed");
    // The checkout moved on to a newer commit.
    fs::write(root.join("README.md"), "atomos, newer\n").expect("written");
    succeeded(
        "git",
        &["commit", "--quiet", "--all", "--message", "newer"],
        &root,
    );
    let newer = succeeded("git", &["rev-parse", "HEAD"], &root);
    let outcome = with();
    assert!(
        matches!(&outcome, Ok(Outcome::Refused(Refusal::Elsewhere { head })) if *head == newer),
        "{outcome:?}"
    );
    assert_eq!(
        names_in(&outbox),
        [ANSWER, REQUEST],
        "nothing laid out, the answer kept"
    );
    // Back at the commit, as it is: laid out.
    succeeded("git", &["checkout", "--quiet", &commit], &root);
    assert!(matches!(with(), Ok(Outcome::Signed(_))));
}

/// Verifies: REQ-SIGN-205. Technique: partition -- the answer the owner
/// carried back is a refusal. Oracle: the lane module's protocol: the
/// refusal and its commit handed to the verifier, which says why, and
/// nothing laid out.
#[test]
fn a_refusal_carried_back_is_handed_to_the_verifier_and_nothing_is_laid_out() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = packaged(directory.path(), &commit, &[(PACKAGE, b"the package\n")]);
    let outbox = directory.path().join("outbox");
    assert!(matches!(
        run(&root, &commit, &build, &outbox),
        Outcome::Requested(_)
    ));
    let answer = outbox.join(ANSWER);
    fs::create_dir_all(&answer).expect("made");
    fs::write(answer.join(COMMIT), format!("{commit}\n")).expect("written");
    fs::write(answer.join("refused"), "the statement names another run\n").expect("written");
    // The stand-in says the refusal only where it was handed the refusal
    // and the commit, and nothing else of an answer.
    let path = directory.path().join("refuses");
    atomos_testkit::executable::write(
        &path,
        "#!/bin/sh\n[ -f \"$2/refused\" ] && [ -f \"$2/commit\" ] && [ ! -e \"$2/SHA256SUMS\" ] || exit 9\necho 'atomos-release-signer: the signer refused: the statement names another run' >&2\nexit 1\n",
        0o755,
    );
    let outcome = outcome_of(&root, (&commit, &build), &outbox, Program::new(&path));
    assert!(
        matches!(&outcome, Ok(Outcome::Refused(Refusal::Rejected(said))) if said.ends_with("the statement names another run")),
        "{outcome:?}"
    );
    assert_eq!(names_in(&outbox), [ANSWER, REQUEST]);
}

/// Verifies: REQ-SIGN-205. Technique: fault injection -- an outbox that is
/// no directory. Oracle: the lane module's errors: a step that cannot write
/// is said with the path, never taken for a refusal.
#[test]
fn an_outbox_that_cannot_be_written_is_said_with_its_path() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = release_build(directory.path(), &commit, &entries(&[(PACKAGE, A)]));
    let outbox = directory.path().join("outbox");
    fs::write(&outbox, "no directory\n").expect("written");
    let error = lane::request(&Asked {
        root: &root,
        keys: &root.join("docs"),
        revision: &commit,
        build: &build,
        outbox: &outbox,
        verifier: Program::new("/nonexistent/verifier"),
    })
    .expect_err("not written");
    assert!(
        matches!(&error, lane::Error::Unwritten { path, .. } if *path == outbox.join(ANSWER)),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-SIGN-218. Technique: partition -- an artefact named as a
/// file the release lays beside its artefacts. Oracle: docs/releases.md,
/// "What a release holds": nothing asked of such a build, so no artefact
/// stands in for a verified file.
#[test]
fn a_build_with_an_artefact_named_as_a_file_of_the_release_is_refused() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    for name in [CHECKS, "SHA256SUMS.sig", "provenance.atomos-build4.json"] {
        let build = packaged(
            directory.path(),
            &commit,
            &[(PACKAGE, b"the package\n"), (name, b"stand-in\n")],
        );
        let outbox = directory.path().join(format!("outbox-{name}"));
        let outcome = run(&root, &commit, &build, &outbox);
        assert!(
            matches!(&outcome, Outcome::Refused(Refusal::Unreleased(Unreleased::Unattested(Unattested::Reserved { name: refused, .. }))) if refused == name),
            "{name}: {outcome:?}"
        );
        assert!(names_in(&outbox).is_empty(), "{name}: nothing asked");
        fs::remove_file(build.join(name)).expect("removed");
    }
}

/// Verifies: REQ-SIGN-160. Technique: partition. Oracle: the publication's
/// precondition.
#[test]
fn a_commit_whose_release_set_is_no_root_of_the_epoch_generator_is_held_though_its_build_attests_it()
 {
    // Partition of the precondition: no file, a file with no release root.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let listed = entries(&[(PACKAGE, A)]);
    for (name, features) in [
        ("none", None),
        (
            "rootless",
            Some("inputs\t0123456789abcdef\nworkspace\tserde 1.0.0\tstd\n"),
        ),
    ] {
        let place = directory.path().join(name);
        fs::create_dir_all(&place).expect("made");
        let (root, commit) = repository(&place, features);
        let build = release_build(&place, &commit, &listed);
        let outbox = place.join("outbox");
        let outcome = run(&root, &commit, &build, &outbox);
        let expected = if features.is_none() {
            Held::NoFile {
                commit: commit.clone(),
            }
        } else {
            Held::NoRoot {
                commit: commit.clone(),
            }
        };
        assert!(
            matches!(&outcome, Outcome::Held(held) if *held == expected),
            "{outcome:?}"
        );
        // Nothing was handed to the signer.
        assert!(!outbox.join(REQUEST).exists());
    }
}

/// The lane's run on the release build of `commit`, made in `place` and
/// its files then changed by `change`, refused before anything is handed
/// to the signer: the refusal.
fn refused_build(root: &Path, commit: &str, place: &Path, change: impl FnOnce(&Path)) -> Refusal {
    let build = release_build(place, commit, &entries(&[(PACKAGE, A)]));
    change(&build);
    let outbox = place.join("outbox");
    let outcome = run(root, commit, &build, &outbox);
    assert!(!outbox.join(REQUEST).exists(), "{}", place.display());
    let Outcome::Refused(refusal) = outcome else {
        panic!("{}: not refused: {outcome:?}", place.display());
    };
    refusal
}

/// Verifies: REQ-SIGN-160. Technique: partition, one fault at a time. Oracle:
/// decision 0115 §2 as amended.
#[test]
fn a_release_build_whose_statement_is_not_of_the_tested_package_of_the_commit_is_refused() {
    // Partition of what the one build's statement must say, one broken at
    // a time, each refused before anything is handed to the signer: the
    // commit to be released, the reference surroundings, the stage-3 run,
    // exactly the artefacts of its list; and a rebuild, which is none.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let refused = |case: &str, change: &dyn Fn(&mut Statement)| {
        refused_build(&root, &commit, &directory.path().join(case), |build| {
            restated(build, change);
        })
    };
    let refusal = refused("commit", &|said| {
        OTHER.clone_into(&mut said.predicate.build_definition.external_parameters.commit);
    });
    assert!(
        matches!(
            &refusal,
            Refusal::Unreleased(Unreleased::Unattested(Unattested::Commit { side: Side::Release, said, commit: asked }))
                if said == OTHER && *asked == commit
        ),
        "{refusal:?}"
    );
    let refusal = refused("surroundings", &|said| {
        "changed".clone_into(
            &mut said
                .predicate
                .build_definition
                .internal_parameters
                .environment,
        );
    });
    assert!(
        matches!(
            &refusal,
            Refusal::Unreleased(Unreleased::Unattested(Unattested::Surroundings { side: Side::Release, said }))
                if said == "changed"
        ),
        "{refusal:?}"
    );
    let refusal = refused("untested", &|said| {
        said.predicate
            .build_definition
            .internal_parameters
            .tested_by = None;
    });
    assert!(
        matches!(
            &refusal,
            Refusal::Unreleased(Unreleased::Unattested(Unattested::Untested {
                side: Side::Release
            }))
        ),
        "{refusal:?}"
    );
    let refusal = refused("subjects", &|said| {
        B.clone_into(&mut said.subject[0].digest.sha256);
    });
    assert!(
        matches!(
            &refusal,
            Refusal::Unreleased(Unreleased::Unattested(Unattested::Subjects {
                side: Side::Release
            }))
        ),
        "{refusal:?}"
    );
    assert_eq!(
        atomos_error::said(&refusal),
        "the release build's statement is not about exactly the artefacts of its list, with their sums"
    );
    // A rebuild, whatever its list, is no release.
    let place = directory.path().join("rebuild");
    let rebuild = builder(&place, "router", &commit, &entries(&[(PACKAGE, A)]));
    let outcome = run(&root, &commit, &rebuild, &place.join("outbox"));
    assert!(
        matches!(
            &outcome,
            Outcome::Refused(Refusal::Unreleased(Unreleased::Unattested(Unattested::Surroundings { side: Side::Release, said })))
                if said == "changed"
        ),
        "{outcome:?}"
    );
}

/// Verifies: REQ-SIGN-162. Technique: partition. Oracle: the repository at the
/// commit.
#[test]
fn a_release_build_whose_version_or_lock_list_is_not_its_commit_s_is_refused_by_the_lane() {
    // Partition of the inputs the lane holds the statement to, read from
    // the repository: the version the commit makes (its workspace's, a
    // nightly of its day) and its lock list's SHA-256, each broken alone in
    // the statement, and then in the commit. Each is refused
    // before anything is handed to the signer, which reads no repository
    // and could not tell. The statement is otherwise whole: the commit, the
    // reference surroundings, the run and the list all hold.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let refused = |case: &str, change: &dyn Fn(&mut Statement)| {
        refused_build(&root, &commit, &directory.path().join(case), |build| {
            restated(build, change);
        })
    };
    let refusal = refused("version", &|said| {
        "0.1.0-nightly.20261223"
            .clone_into(&mut said.predicate.build_definition.external_parameters.version);
    });
    assert_eq!(
        atomos_error::said(&refusal),
        format!(
            "the release build's statement names the version \"0.1.0-nightly.20261223\", where the commit makes \"{VERSION}\""
        )
    );
    assert!(
        matches!(
            &refusal,
            Refusal::Unreleased(Unreleased::Unattested(Unattested::Source {
                side: Side::Release,
                what: "the version",
                ..
            }))
        ),
        "{refusal:?}"
    );
    let refusal = refused("lock", &|said| {
        let lock = said
            .predicate
            .build_definition
            .resolved_dependencies
            .iter_mut()
            .find(|dependency| dependency.name.as_deref() == Some("Cargo.lock"))
            .expect("the lock list");
        lock.digest.sha256 = Some(A.to_owned());
    });
    assert_eq!(
        atomos_error::said(&refusal),
        format!(
            "the release build's statement names the lock list's SHA-256 \"{A}\", where the commit makes \"{L}\""
        )
    );
    // A commit of another lock list, the build's statement unchanged:
    // the lane reads the lock list of the commit it is asked, not the
    // statement's.
    fs::write(root.join("Cargo.lock"), "version = 4\n").expect("written");
    succeeded(
        "git",
        &["commit", "--quiet", "--all", "--message", "relocked"],
        &root,
    );
    let relocked = succeeded("git", &["rev-parse", "HEAD"], &root);
    let refusal = refused_build(&root, &relocked, &directory.path().join("relocked"), |_| ());
    assert!(
        matches!(
            &refusal,
            Refusal::Unreleased(Unreleased::Unattested(Unattested::Source { what: "the lock list's SHA-256", said, made, .. }))
                if said == L && made != L
        ),
        "{refusal:?}"
    );
}

/// Verifies: REQ-SIGN-160. Technique: partition. Oracle: the list's and the
/// statement's forms.
#[test]
fn a_release_build_whose_list_or_statement_is_none_is_refused() {
    // Partition of the build's files: a statement that is none, a list
    // that is none, a list that is not there.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let refused = |case: &str, change: &dyn Fn(&Path)| {
        refused_build(&root, &commit, &directory.path().join(case), change)
    };
    let refusal = refused("statement", &|build| {
        fs::write(build.join(STATEMENT_FILE), "{}").expect("written");
    });
    assert!(
        matches!(&refusal, Refusal::Unreleased(Unreleased::Statement { .. })),
        "{refusal:?}"
    );
    let refusal = refused("list", &|build| {
        fs::write(build.join(SUMS), "x\n").expect("written");
    });
    assert!(
        matches!(&refusal, Refusal::Unreleased(Unreleased::List { .. })),
        "{refusal:?}"
    );
    assert!(
        atomos_error::said(&refusal)
            .starts_with("the release build's SHA256SUMS is not a list of sums: line 1 "),
        "{refusal:?}"
    );
    let refusal = refused("unread", &|build| {
        fs::remove_file(build.join(SUMS)).expect("removed");
    });
    assert!(
        matches!(&refusal, Refusal::Unreleased(Unreleased::Unread { path, .. }) if path.ends_with(SUMS)),
        "{refusal:?}"
    );
}

/// Verifies: REQ-SIGN-160. Technique: boundary. Oracle:
/// `exchange::LONGEST_FILE`.
#[test]
fn a_build_s_file_beyond_the_longest_is_refused_unread() {
    // Boundary values of a file's length: at the bound it is read, and
    // refused as no list; one byte beyond it is refused unread.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let listed = entries(&[(PACKAGE, A)]);
    for (length, beyond, outbox) in [(LONGEST_FILE, false, "v"), (LONGEST_FILE + 1, true, "u")] {
        let length = usize::try_from(length).expect("a length");
        let long = release_build(
            &directory.path().join(format!("long-{outbox}")),
            &commit,
            &listed,
        );
        fs::write(long.join(SUMS), vec![b'a'; length]).expect("written");
        let outcome = run(&root, &commit, &long, &directory.path().join(outbox));
        let refused = if beyond {
            matches!(&outcome, Outcome::Refused(Refusal::Unreleased(Unreleased::Oversized { path })) if path == &long.join(SUMS))
        } else {
            matches!(
                &outcome,
                Outcome::Refused(Refusal::Unreleased(Unreleased::List { .. }))
            )
        };
        assert!(refused, "{length}: {outcome:?}");
    }
}

/// Verifies: R9.5. Technique: breaker -- one row added to the list of a
/// commit that signs, in a repository Git reads as the release does.
/// Oracle: R9.5 -- no release while a list holds a row for a shipped
/// language -- and the list, message and language the refusal names.
#[test]
fn a_commit_whose_list_holds_a_row_for_a_shipped_language_is_held() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, _) = repository(directory.path(), Some(ROOTED));
    let po = root.join("crates/atomos-alpha/po");
    fs::create_dir_all(&po).expect("made");
    let head = "# SPDX-License-Identifier: GPL-3.0-or-later\n# The messages new in the port.\n";
    fs::write(po.join("LINGUAS"), "de\n").expect("written");
    fs::write(po.join("untranslated.tsv"), head).expect("written");
    let committed = |message: &str| {
        succeeded("git", &["add", "--all"], &root);
        succeeded("git", &["commit", "--quiet", "--message", message], &root);
        succeeded("git", &["rev-parse", "HEAD"], &root)
    };
    let translated = committed("every message translated");
    assert_eq!(signable(&root, &translated), Ok(()));
    fs::write(
        po.join("untranslated.tsv"),
        format!("{head}\tSave\tnew in the port, by 1.0\n"),
    )
    .expect("written");
    let breaker = committed("a message left untranslated");
    assert_eq!(
        signable(&root, &breaker),
        Err(Held::Untranslated {
            commit: breaker.clone(),
            lists: "crates/atomos-alpha/po/untranslated.tsv: \"\\tSave\\tnew in the port, by 1.0\" (in de)".to_owned(),
        })
    );
}

#[test]
fn two_builds_of_the_same_list_agree_wherever_they_ran() {
    // Equivalence classes of two builds compared (`release compare`, a
    // tool run by no job): the release VM's package and a build the CI made
    // of the same commit for its own tests, in either order, and two builds
    // on the release VM itself -- the same-machine repeat D-20261224-0010
    // keeps -- each pair agrees on the list both wrote, of the commit the
    // first names.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let listed = entries(&[(PACKAGE, A), (BILL, B)]);
    let release = release_build(&directory.path().join("release"), NAMED, &listed);
    let ci_build = builder(
        &directory.path().join("ci-build"),
        "atomos-build5",
        NAMED,
        &listed,
    );
    let again = release_build(&directory.path().join("again"), NAMED, &listed);
    for (first, second) in [
        (&release, &ci_build),
        (&ci_build, &release),
        (&release, &again),
    ] {
        let (agreed, commit) = compared(first, second, None).expect("agreed");
        assert_eq!(agreed.bytes(), listing(&listed));
        assert_eq!(commit, NAMED);
    }
}

#[test]
fn a_single_changed_byte_in_any_artefact_s_sum_is_refused_naming_that_artefact_with_its_evidence() {
    // Metamorphic, each artefact in turn: two builds compared, one digit of
    // one sum changed in the second. The refusal is kept first in the
    // evidence's directory, and diffoscope's fate beside it -- here no
    // artefact's file is in a build's directory, so it has nothing to
    // compare (decision 0115 §3).
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let names = [BILL, PACKAGE, "INSTALL.txt"];
    let listed = entries(&[(names[0], A), (names[1], A), (names[2], A)]);
    let first = release_build(directory.path(), NAMED, &listed);
    let digest = format!("{}2", &A[..63]);
    for (index, name) in names.iter().enumerate() {
        let mut changed = listed.clone();
        changed[index].digest = Digest::of_text(&digest).expect("a digest");
        let place = directory.path().join(format!("changed-{index}"));
        let second = builder(&place, "router", NAMED, &changed);
        let evidence = place.join("evidence");
        let Err((refusal, report)) = compared(&first, &second, Some(&evidence)) else {
            panic!("{name} differs, and the builds were said to agree");
        };
        assert!(
            matches!(
                &refusal,
                Differing::Disagreement(Disagreement::Differs { name: differing, .. })
                    if differing == name
            ),
            "{refusal:?}"
        );
        let said = atomos_error::said(&refusal);
        assert_eq!(
            said,
            format!(
                "{name} differs: the first build made SHA-256 {A}, the second {digest}; it is not reproduced"
            )
        );
        assert_eq!(report, Some(Report::Missing(first.join(name))));
        assert_eq!(
            fs::read_to_string(evidence.join(REFUSAL)).expect("kept"),
            format!("{said}\n")
        );
    }
}

#[test]
fn an_artefact_missing_or_extra_on_one_side_is_refused_naming_it_and_the_build_that_made_it() {
    // Partition: the artefact made by the first build alone, by the second
    // alone.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let both = entries(&[(BILL, A), (PACKAGE, B)]);
    let one = entries(&[(PACKAGE, B)]);
    for (index, (first, second, side)) in [(&both, &one, Side::First), (&one, &both, Side::Second)]
        .into_iter()
        .enumerate()
    {
        let place = directory.path().join(index.to_string());
        let first = release_build(&place, NAMED, first);
        let second = builder(&place, "router", NAMED, second);
        let Err((refusal, report)) = compared(&first, &second, None) else {
            panic!("{BILL} was made by one build alone, and the builds were said to agree");
        };
        assert!(
            matches!(
                &refusal,
                Differing::Disagreement(Disagreement::Alone { name, side: alone })
                    if name == BILL && *alone == side
            ),
            "{refusal:?}"
        );
        assert_eq!(
            atomos_error::said(&refusal),
            format!("{BILL} was made by {side} alone: it is not reproduced")
        );
        assert_eq!(report, None);
    }
}

/// A repository whose `ci/release-package.sh` is `script`, its commit on
/// `main`.
fn packaged_by(directory: &Path, script: &str) -> PathBuf {
    let root = directory.join("repository");
    fs::create_dir_all(root.join("ci")).expect("made");
    fs::write(
        root.join("Cargo.toml"),
        "[workspace.package]\nversion = \"0.1.0\"\n",
    )
    .expect("written");
    fs::write(root.join("Cargo.lock"), "version = 4\n").expect("written");
    fs::write(root.join("ci/release-package.sh"), script).expect("written");
    atomos_testkit::repository::made(&root, &["--initial-branch=main"]);
    succeeded("git", &["add", "--all"], &root);
    succeeded(
        "git",
        &["commit", "--quiet", "--message", "a release"],
        &root,
    );
    root
}

#[test]
fn a_release_build_past_its_deadline_is_ended_and_leaves_no_release() {
    // Boundary of the deadline: a build of the commit's own script that
    // sleeps past a second given to it.
    use atomos_ci::release::build::{Asked, build};
    use atomos_release_record::provenance::Environment;
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    // It sleeps as long as a test waits for an answer at the most: a build
    // that held no deadline ends there, and the test fails at once, saying
    // so, and leaves nothing running.
    let script = format!(
        "#!/bin/bash\nexec sleep {}\n",
        Timeout::Answer.duration().as_secs()
    );
    let root = packaged_by(directory.path(), &script);
    let builds = directory.path().join("builds");
    let started = Instant::now();
    let built = build(
        &Asked {
            root: &root,
            environment: Environment::Reference,
            tested_by: Some(RUN),
            revision: "main",
            builds: &builds,
            within: Duration::from_secs(1),
            stop: None,
        },
        &atomos_output::Output::kept(false).0,
    );
    let Err(error) = built else {
        panic!(
            "the build was not ended at its deadline of 1 s: it came out {built:?} after {:?}",
            started.elapsed()
        );
    };
    assert!(
        started.elapsed() < Timeout::Answer.duration(),
        "{:?}: {}",
        started.elapsed(),
        atomos_error::said(&error)
    );
    assert!(
        atomos_error::said(&error)
            .starts_with("ci/release-package.sh ran past its 1 s and was ended; its log is "),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        !builds
            .join(succeeded("git", &["rev-parse", "HEAD"], &root))
            .exists()
    );
}

#[test]
fn a_release_build_whose_job_is_asked_to_end_ends_its_script_and_says_so() {
    // State transition: the job that builds the release -- stage 3's -- is
    // asked to end while ci/release-package.sh runs, well within its
    // deadline: the script is ended and reaped, the build says why, and no
    // release is left.

    use atomos_ci::release::build::{Asked, Error, WITHIN, build};
    use atomos_release_record::provenance::Environment;
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = packaged_by(
        directory.path(),
        "#!/bin/bash\necho $$ > \"$(dirname \"$1\")/pid.part\"\nmv \"$(dirname \"$1\")/pid.part\" \"$(dirname \"$1\")/pid\"\nexec sleep 600\n",
    );
    let builds = directory.path().join("builds");
    let commit = succeeded("git", &["rev-parse", "HEAD"], &root);
    let pid = builds.join(format!("{commit}.work/pid"));
    let stop = Stop::new();
    let (error, script) = std::thread::scope(|scope| {
        let asker = scope.spawn(|| {
            let deadline = Instant::now() + Timeout::Answer.duration();
            while !pid.is_file() && Instant::now() < deadline {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): the build's pid file looked for every 20 ms; the event it should wait on instead: the file made, watched by inotify as atomos_testkit::run::watched waits"
                )]
                std::thread::sleep(Duration::from_millis(20));
            }
            let script = fs::read_to_string(&pid).expect("the script's process");
            stop.set();
            script.trim().to_owned()
        });
        let error = build(
            &Asked {
                root: &root,
                environment: Environment::Reference,
                tested_by: Some(RUN),
                revision: "main",
                builds: &builds,
                within: WITHIN,
                stop: Some(&stop),
            },
            &atomos_output::Output::kept(false).0,
        )
        .expect_err("ended");
        (error, asker.join().expect("the asker ended"))
    });
    assert!(
        matches!(error, Error::Stopped { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        atomos_error::said(&error).starts_with(
            "the job that builds the release was asked to end, and ended ci/release-package.sh; its log is "
        ),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        !Path::new("/proc").join(&script).exists(),
        "{script} outlived the build"
    );
    assert!(!builds.join(&commit).exists());
}
