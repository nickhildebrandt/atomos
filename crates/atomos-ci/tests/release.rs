// SPDX-License-Identifier: Apache-2.0

//! The release's steps the CI's driver takes itself (decision 0115 as
//! amended on 2026-12-24 and 2026-12-26, D-20261224-0010), on build
//! directories, repositories, outboxes and exchanges of the tests' own:
//! the lane on the publishing builder (`atomos_ci::release::lane`), which
//! checks the one build against its commit and the repository, asks for
//! its signature through the outbox and takes the answer by the verifier
//! it is given -- here stand-ins for `atomos-release-signer verify`, whose
//! own tests and the end to end are in atomos-release-signer's (the
//! transport on the signer's host is a program of its own, tested in
//! atomos-release-transport's); and two builds of one machine compared
//! (`release compare`), a test of repeatability.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use atomos_ci::process::Program;
use atomos_ci::release::compare::{Disagreement, Refusal as Differing, compared};
use atomos_ci::release::evidence::{REFUSAL, Report};
use atomos_ci::release::held::{FEATURES, Held, signable};
use atomos_ci::release::lane::{self, ANSWER_WITHIN, Asked, Outcome, Refusal};
use atomos_release_record::exchange::{
    ANSWER, BUILD, COMMIT, LONGEST_FILE, REQUEST, TAKEN, Unreleased,
};
use atomos_release_record::provenance::{Made, STATEMENT_FILE, Side, Statement, Unattested};
use atomos_release_record::sums::{Digest, Entry, SUMS};
use atomos_syscall_process::replacement;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

const PACKAGE: &str = "atomos_0.1.0~nightly.20261222-1_amd64.deb";
const BILL: &str = "atomos-0.1.0-nightly.20261222.cdx.json";
const A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
/// The lock list of the tests' repository, and its SHA-256 (as
/// `sha256sum` says it): what the release's statement must name.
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
    succeeded("git", &["init", "--quiet", "--initial-branch=main"], &root);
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
const ROOTED: &str = "inputs\tabc\nworkspace\tserde 1.0.0\tstd\nrelease\tserde 1.0.0\tstd\n";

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
            times: (1, 2),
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
/// `outbox`, at `now`, its answers taken by `verifier`.
fn outcome_of(
    root: &Path,
    (commit, build): (&str, &Path),
    outbox: &Path,
    (verifier, now): (Program, SystemTime),
) -> Outcome {
    fs::create_dir_all(outbox).expect("made");
    lane::request(&Asked {
        root,
        keys: &root.join("docs"),
        revision: commit,
        build,
        outbox,
        verifier,
        now,
    })
    .expect("the outbox is writable")
}

/// A run of the lane now, which reaches no answer: its verifier is none.
fn run(root: &Path, commit: &str, build: &Path, outbox: &Path) -> Outcome {
    outcome_of(
        root,
        (commit, build),
        outbox,
        (Program::new("/nonexistent/verifier"), SystemTime::now()),
    )
}

/// The permissions of `path`.
fn mode(path: &Path) -> u32 {
    std::os::unix::fs::PermissionsExt::mode(&fs::metadata(path).expect("there").permissions())
        & 0o7777
}

/// Verifies: REQ-SIGN-205. Technique: state transition, boundary. Oracle: the
/// lane module's protocol.
#[test]
fn a_release_build_that_attests_its_commit_is_asked_for_whole_waited_for_and_withdrawn_unanswered()
{
    // State transitions of a request (decision 0115 §2 as amended
    // 2026-12-26; the lane module's protocol): none -> requested -> waiting
    // while younger than ANSWER_WITHIN -> withdrawn and said unanswered at
    // it (boundary) -> requested again. Oracle: the outbox's documented
    // form -- the commit and the build's list and statement as the build
    // wrote them, directories 2770 and files 0660 whatever the lane's mask.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = release_build(directory.path(), &commit, &entries(&[(PACKAGE, A)]));
    let outbox = directory.path().join("outbox");
    let at = |now| {
        outcome_of(
            &root,
            (&commit, &build),
            &outbox,
            (Program::new("/nonexistent/verifier"), now),
        )
    };
    let started = SystemTime::now();
    assert!(matches!(at(started), Outcome::Requested));
    let request = outbox.join(REQUEST);
    assert_eq!(
        fs::read_to_string(request.join(COMMIT)).expect("read"),
        format!("{commit}\n")
    );
    for name in [SUMS, STATEMENT_FILE] {
        assert_eq!(
            fs::read(request.join(BUILD).join(name)).expect("read"),
            fs::read(build.join(name)).expect("read"),
            "{name}"
        );
    }
    for directory in [request.clone(), request.join(BUILD)] {
        assert_eq!(mode(&directory), 0o2770, "{}", directory.display());
    }
    for file in [
        request.join(COMMIT),
        request.join(BUILD).join(SUMS),
        request.join(BUILD).join(STATEMENT_FILE),
    ] {
        assert_eq!(mode(&file), 0o660, "{}", file.display());
    }
    let made = fs::metadata(&request)
        .and_then(|metadata| metadata.modified())
        .expect("its time");
    assert!(
        matches!(at(made + ANSWER_WITHIN - Duration::from_secs(1)), Outcome::Waiting(since) if since == made)
    );
    assert!(matches!(
        at(made + ANSWER_WITHIN),
        Outcome::Refused(Refusal::Unanswered)
    ));
    assert!(!request.exists());
    assert_eq!(
        atomos_error::said(&Refusal::Unanswered),
        "the signer's host did not answer within 60 min: the request is withdrawn, and the next run asks again"
    );
    assert!(matches!(at(SystemTime::now()), Outcome::Requested));
    assert!(request.is_dir());
}

/// Verifies: REQ-SIGN-205. Technique: state transition. Oracle: the lane
/// module's protocol.
#[test]
fn a_request_the_signer_s_host_took_is_waited_for_and_withdrawn_as_one_in_the_outbox() {
    // State transition: requested -> taken (the transport's rename) ->
    // waiting -> withdrawn past ANSWER_WITHIN, the taken request removed.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = release_build(directory.path(), &commit, &entries(&[(PACKAGE, A)]));
    let outbox = directory.path().join("outbox");
    assert!(matches!(
        run(&root, &commit, &build, &outbox),
        Outcome::Requested
    ));
    replacement::moved(
        replacement::Name::path(&outbox.join(REQUEST)),
        replacement::Name::path(&outbox.join(TAKEN)),
        replacement::Existing::Refused,
    )
    .expect("taken");
    assert!(matches!(
        run(&root, &commit, &build, &outbox),
        Outcome::Waiting(_)
    ));
    assert!(!outbox.join(REQUEST).exists());
    let late = SystemTime::now() + ANSWER_WITHIN;
    let outcome = outcome_of(
        &root,
        (&commit, &build),
        &outbox,
        (Program::new("/nonexistent/verifier"), late),
    );
    assert!(
        matches!(outcome, Outcome::Refused(Refusal::Unanswered)),
        "{outcome:?}"
    );
    assert!(!outbox.join(TAKEN).exists());
}

/// Verifies: REQ-SIGN-205. Technique: state partition. Oracle: the lane
/// module's protocol.
#[test]
fn a_request_taken_request_or_answer_of_another_commit_gives_way_to_the_new_request() {
    // State partition of the outbox a new commit meets: a request, a taken
    // request and an answer, each of another commit (or of none); each is
    // replaced or removed, and the request is of the new commit.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = release_build(directory.path(), &commit, &entries(&[(PACKAGE, A)]));
    let outbox = directory.path().join("outbox");
    for (name, said) in [
        (REQUEST, format!("{OTHER}\n")),
        (TAKEN, format!("{OTHER}\n")),
        (ANSWER, "stale\n".to_owned()),
    ] {
        fs::create_dir_all(outbox.join(name)).expect("made");
        fs::write(outbox.join(name).join(COMMIT), said).expect("written");
    }
    assert!(matches!(
        run(&root, &commit, &build, &outbox),
        Outcome::Requested
    ));
    assert_eq!(
        fs::read_to_string(outbox.join(REQUEST).join(COMMIT)).expect("read"),
        format!("{commit}\n")
    );
    assert!(!outbox.join(TAKEN).exists());
    assert!(!outbox.join(ANSWER).exists());
    // And where a file of no request or answer stands at either name: it
    // gives way too.
    fs::remove_dir_all(outbox.join(REQUEST)).expect("removed");
    fs::write(outbox.join(ANSWER), "no answer\n").expect("written");
    fs::write(outbox.join(TAKEN), "no request\n").expect("written");
    assert!(matches!(
        run(&root, &commit, &build, &outbox),
        Outcome::Requested
    ));
    assert!(!outbox.join(TAKEN).exists());
    assert!(!outbox.join(ANSWER).exists());
}

/// Verifies: REQ-SIGN-205. Technique: partition of the verifier's status.
/// Oracle: the verifier's documented exit statuses.
#[test]
fn an_answer_to_the_commit_is_taken_by_what_its_verifier_says() {
    // Partition of the verifier's status (the signer's `verify`: 0
    // verified, 1 rejected, anything else no verdict): signed with the
    // answer's place, refused with its last line, and an error naming the
    // status. Stand-ins: true, false and test, which ends 2 on the five
    // words it is given. A verifier that cannot be started is an error.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = release_build(directory.path(), &commit, &entries(&[(PACKAGE, A)]));
    let outbox = directory.path().join("outbox");
    fs::create_dir_all(outbox.join(ANSWER)).expect("made");
    fs::write(outbox.join(ANSWER).join(COMMIT), format!("{commit}\n")).expect("written");
    let with = |verifier: &str| {
        lane::request(&Asked {
            root: &root,
            keys: &root.join("docs"),
            revision: &commit,
            build: &build,
            outbox: &outbox,
            verifier: Program::new(verifier),
            now: SystemTime::now(),
        })
    };
    assert!(
        matches!(with("/bin/true"), Ok(Outcome::Signed(answer)) if answer == outbox.join(ANSWER))
    );
    assert!(matches!(
        with("/bin/false"),
        Ok(Outcome::Refused(Refusal::Rejected(said))) if said.is_empty()
    ));
    let error = with("/usr/bin/test").expect_err("no verdict");
    assert!(
        matches!(&error, lane::Error::Verifier { status: 2, .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(matches!(
        with("/nonexistent/verifier"),
        Err(lane::Error::Program(_))
    ));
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
            Some("inputs\tabc\nworkspace\tserde 1.0.0\tstd\n"),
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

/// The lane's run on the release build of `commit`, made in `place` and
/// its files then changed by `change`, refused before anything is handed
/// to the signer: the refusal.
fn refused_build(root: &Path, commit: &str, place: &Path, change: impl FnOnce(&Path)) -> Refusal {
    let build = release_build(place, commit, &entries(&[(PACKAGE, A)]));
    change(&build);
    let outbox = place.join("exchange");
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
    for (length, beyond, exchange) in [(LONGEST_FILE, false, "v"), (LONGEST_FILE + 1, true, "u")] {
        let length = usize::try_from(length).expect("a length");
        let long = release_build(
            &directory.path().join(format!("long-{exchange}")),
            &commit,
            &listed,
        );
        fs::write(long.join(SUMS), vec![b'a'; length]).expect("written");
        let outcome = run(&root, &commit, &long, &directory.path().join(exchange));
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
    succeeded("git", &["init", "--quiet", "--initial-branch=main"], &root);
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
        &atomos_output::Output::new(false),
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
    use std::sync::atomic::{AtomicBool, Ordering};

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
    let stop = AtomicBool::new(false);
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
            stop.store(true, Ordering::SeqCst);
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
            &atomos_output::Output::new(false),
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
