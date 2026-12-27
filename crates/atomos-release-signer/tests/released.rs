// SPDX-License-Identifier: Apache-2.0

//! The release signer end to end (decision 0115 as amended on 2026-12-24
//! and 2026-12-26; the owner, 2026-12-23 02:29 and 06:52, D-20261223-0229,
//! D-20261223-0652-2; Q-410): the lane on a publishing builder of the
//! test's own (`atomos_ci::release::lane`), the transport
//! (`atomos_release_transport`) against a local SFTP server standing for
//! the builder's sshd (`sftp -D`), the signer as
//! the program its unit runs, `atomos-release-signer sign`, with a key
//! seed of the test's own in its credentials directory -- never the
//! project's -- and the lane taking the answer by the same program's
//! `verify`. The seam's own refusals and the verifier's on forged answers
//! are held through the library; the units that run the programs are read
//! as they ship in `ci/jobs/`.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use atomos_ci::process::Program;
use atomos_ci::release::held::FEATURES;
use atomos_ci::release::lane::{self, Asked, Outcome, PUBLIC_KEY, Refusal};
use atomos_cryptography::signature::{Namespace, PublicKey, SigningKey};
use atomos_release_record::checks::CHECKS;
use atomos_release_record::exchange::{
    ANSWER, BUILD, COMMIT, KIND, LONGEST_FILE, REFUSED, REQUEST, Request, SIGNING, Unreleased,
};
use atomos_release_record::provenance::{Made, STATEMENT_FILE, Side, Statement, Unattested};
use atomos_release_record::sums::{Digest, Entry, SUMS};
use atomos_release_signer::key::CREDENTIAL;
use atomos_release_signer::seam::{self, Answer, Refused};
use atomos_release_signer::verdict;
use atomos_release_signer::verify::{self, Rejected};
use atomos_release_transport::{self as transport, Builder, Fetched, Returned};
use atomos_secret::Key;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::{Strategy, prop, prop_assert, prop_assert_eq};
use proptest::proptest;

/// The program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-release-signer");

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

/// OpenSSH's SFTP server, standing for the publishing builder's sshd's
/// `internal-sftp` (Debian's openssh-sftp-server; ci/tools.tsv).
const SFTP_SERVER: &str = "/usr/lib/openssh/sftp-server";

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

/// The file the owner keeps beside the credentials directory
/// `credentials`, which `LoadCredential=` loaded the copy in it from.
fn kept(credentials: &Path) -> PathBuf {
    credentials.with_extension("key")
}

/// A release key of the test's own, made from the seed of `byte`: its
/// seed in the file the owner keeps (0600, [`kept`]) and in a credentials
/// directory as `LoadCredential=` lays it (0400), and its public half as
/// the repository keeps it (`release-key.pem`) in a keys directory. The
/// credentials directory, the keys directory and the key.
fn key(directory: &Path, name: &str, byte: u8) -> (PathBuf, PathBuf, SigningKey) {
    let credentials = directory.join(format!("{name}-credentials"));
    let keys = directory.join(format!("{name}-keys"));
    fs::create_dir_all(&credentials).expect("made");
    fs::create_dir_all(&keys).expect("made");
    fs::write(kept(&credentials), [byte; 32]).expect("written");
    fs::set_permissions(kept(&credentials), fs::Permissions::from_mode(0o600)).expect("its mode");
    let seed = credentials.join(CREDENTIAL);
    fs::write(&seed, [byte; 32]).expect("written");
    fs::set_permissions(&seed, fs::Permissions::from_mode(0o400)).expect("its mode");
    let signing = SigningKey::from_seed(&Key::new(Box::new([byte; 32]))).expect("a key");
    fs::write(
        keys.join(PUBLIC_KEY),
        signing.public().to_pem().expect("its PEM"),
    )
    .expect("written");
    // The tier verdict's key configured beside it, a throwaway of its own.
    let verdict = SigningKey::from_seed(&Key::new(Box::new([!byte; 32]))).expect("a key");
    fs::write(
        credentials.join(verdict::CREDENTIAL),
        verdict.public().to_pem().expect("its PEM"),
    )
    .expect("written");
    (credentials, keys, signing)
}

/// The program run with `arguments`, the credentials directory
/// `credentials` where one is given: its status and what it said on its
/// standard output and error.
///
/// It runs as its unit's manager reads the key: the files the test made
/// are root's (`unshare --map-root-user` maps the test's account to root in
/// a user namespace of its own), and the program has no capability there
/// (`setpriv` empties its bounding and inheritable sets), so that it reads
/// and writes by the files' modes alone, as the signer's unit does.
fn signer(arguments: &[&OsStr], credentials: Option<&Path>) -> (Option<i32>, Vec<u8>, String) {
    let mut run = Run::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "setpriv",
            "--bounding-set=-all",
            "--inh-caps=-all",
            PROGRAM,
        ])
        .args(arguments)
        .env_remove("CREDENTIALS_DIRECTORY")
        .timeout(Timeout::Answer);
    if let Some(credentials) = credentials {
        run = run.env("CREDENTIALS_DIRECTORY", credentials);
    }
    let said = run.output().expect("the program ran");
    (
        said.status.code(),
        said.stdout,
        String::from_utf8_lossy(&said.stderr).into_owned(),
    )
}

/// The publishing builder's outbox in `directory`, and the transport's
/// way to it: a local SFTP server serving it.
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

/// A run of the lane on `commit`'s build `build`, its outbox `outbox`, its
/// answers taken by the signer's `verify` with the public half in `keys`.
fn lane_run(root: &Path, (commit, build): (&str, &Path), outbox: &Path, keys: &Path) -> Outcome {
    lane::request(&Asked {
        root,
        keys,
        revision: commit,
        build,
        outbox,
        verifier: Program::new(PROGRAM),
        now: SystemTime::now(),
    })
    .expect("the outbox is writable")
}

/// The whole way of a release's signature: the lane asks, the transport
/// fetches, the signer signs as its unit runs it, the transport returns,
/// and the lane takes the answer. What the lane's second run came to.
fn signed_end_to_end(
    root: &Path,
    (commit, build): (&str, &Path),
    (credentials, keys): (&Path, &Path),
    place: &Path,
) -> Outcome {
    let (builder, outbox) = builder_at(place);
    let exchange = place.join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    assert!(matches!(
        lane_run(root, (commit, build), &outbox, keys),
        Outcome::Requested
    ));
    assert_eq!(
        transport::fetch(&builder, &exchange, SystemTime::now()).expect("fetched"),
        Fetched::Request(commit.to_owned())
    );
    let (status, _, errors) = signer(
        &[
            OsStr::new("sign"),
            exchange.as_os_str(),
            kept(credentials).as_os_str(),
        ],
        Some(credentials),
    );
    assert!(matches!(status, Some(0 | 1)), "{status:?}: {errors}");
    assert!(!exchange.join(REQUEST).exists());
    assert!(!exchange.join(SIGNING).exists());
    assert_eq!(
        transport::give_back(&builder, &exchange).expect("returned"),
        Returned::Answer(commit.to_owned())
    );
    lane_run(root, (commit, build), &outbox, keys)
}

/// SHA-256 of `path`, as `sha256sum` says it: an oracle apart from the
/// signer's own.
fn sha256sum(path: &Path) -> String {
    let said = succeeded("sha256sum", &[&path.display().to_string()], Path::new("/"));
    said[..64].to_owned()
}

/// Verifies: REQ-SIGN-206, REQ-SIGN-205, REQ-SIGN-204, REQ-SIGN-161.
/// Technique: state transition, end to end. Oracle: sha256sum and the
/// composite's verification under each namespace.
#[test]
fn a_release_build_that_attests_its_commit_is_signed_end_to_end_under_each_file_s_namespace() {
    // Specification (decision 0115 §2 as amended 2026-12-26; Q-410; the
    // composite's forms, decision 0353): the one build asked for by the
    // lane, fetched by the signer's host, signed by the signer's program,
    // returned, and taken by the lane. Oracles: sha256sum for the
    // statement's sum in CHECKS.txt, and the composite's own verification
    // under each namespace -- the list's signature verifies as a list's and
    // not as CHECKS.txt's, and the other way round.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let listed = entries(&[(PACKAGE, A), (BILL, B)]);
    let build = release_build(directory.path(), &commit, &listed);
    let (credentials, keys, signing) = key(directory.path(), "release", 7);
    let outcome = signed_end_to_end(
        &root,
        (&commit, &build),
        (&credentials, &keys),
        &directory.path().join("way"),
    );
    let Outcome::Signed(answer) = outcome else {
        panic!("not signed: {outcome:?}");
    };
    let published = format!("provenance.{RELEASE_VM}.json");
    assert_eq!(
        names_in(&answer),
        [
            "CHECKS.txt",
            "CHECKS.txt.sig",
            "SHA256SUMS",
            "SHA256SUMS.sig",
            "commit",
            published.as_str(),
        ]
    );
    assert_eq!(
        fs::read(answer.join(SUMS)).expect("read"),
        fs::read(build.join(SUMS)).expect("read")
    );
    let checks = fs::read_to_string(answer.join(CHECKS)).expect("CHECKS.txt");
    let statement = answer.join(&published);
    assert_eq!(
        fs::read_to_string(&statement).expect("published"),
        fs::read_to_string(build.join(STATEMENT_FILE)).expect("written")
    );
    assert!(
        checks.contains(&format!(
            "  Its statement: {published}, SHA-256 {}\n",
            sha256sum(&statement)
        )),
        "{checks}"
    );
    assert!(
        checks.contains(&format!(
            "Built and tested: urn:atomos:builder:{RELEASE_VM}, which packaged the programs\n\
             stage-3 run {RUN} tested.\n"
        )),
        "{checks}"
    );
    assert!(checks.starts_with(&format!("atomos {VERSION}, commit {commit}\n")));
    assert!(checks.ends_with(&String::from_utf8(listing(&listed)).expect("text")));
    let public = signing.public();
    for (name, own, other) in [
        (SUMS, Namespace::ReleaseSums, Namespace::ReleaseChecks),
        (CHECKS, Namespace::ReleaseChecks, Namespace::ReleaseSums),
    ] {
        let bytes = fs::read(answer.join(name)).expect("read");
        let signature = fs::read(answer.join(format!("{name}.sig"))).expect("read");
        assert!(public.verify(own, &bytes, &signature), "{name}");
        assert!(
            !public.verify(other, &bytes, &signature),
            "{name} under another namespace"
        );
    }
    assert_eq!(
        fs::read_to_string(answer.join(COMMIT)).expect("read"),
        format!("{commit}\n")
    );
}

/// Verifies: REQ-SIGN-205. Technique: fault injection. Oracle: the composite's
/// verification by the published public half.
#[test]
fn a_signature_by_a_key_that_is_not_the_project_s_is_refused_by_the_lane() {
    // The signer's host holds another key than the public half the
    // repository keeps: signed, returned, and refused by the lane's
    // verifier as no release, naming the list's signature.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = release_build(directory.path(), &commit, &entries(&[(PACKAGE, A)]));
    let (credentials, _, _) = key(directory.path(), "held", 7);
    let (_, published, _) = key(directory.path(), "published", 8);
    let outcome = signed_end_to_end(
        &root,
        (&commit, &build),
        (&credentials, &published),
        &directory.path().join("way"),
    );
    assert!(
        matches!(&outcome, Outcome::Refused(Refusal::Rejected(said))
            if said == "atomos-release-signer: the signature of SHA256SUMS does not verify with the release key's public half"),
        "{outcome:?}"
    );
}

/// Verifies: REQ-SIGN-205, REQ-SIGN-160. Technique: state transition. Oracle:
/// the exchange module's protocol.
#[test]
fn a_refusal_of_the_signer_s_reaches_the_lane_and_stays_until_a_person_clears_it() {
    // State transitions of one exchange's life: a request whose list is
    // not the one its statement attests (changed in the outbox after the
    // lane asked) refused by the signer and said by the lane; then the
    // lane's next request of a good build signed through the same
    // exchange and outbox.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let build = release_build(directory.path(), &commit, &entries(&[(PACKAGE, A)]));
    let (credentials, keys, _) = key(directory.path(), "release", 7);
    let place = directory.path().join("way");
    let (builder, outbox) = builder_at(&place);
    let exchange = place.join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    assert!(matches!(
        lane_run(&root, (&commit, &build), &outbox, &keys),
        Outcome::Requested
    ));
    fs::write(
        outbox.join(REQUEST).join(BUILD).join(SUMS),
        listing(&entries(&[(PACKAGE, B)])),
    )
    .expect("written");
    assert!(matches!(
        transport::fetch(&builder, &exchange, SystemTime::now()),
        Ok(Fetched::Request(_))
    ));
    let (status, _, errors) = signer(
        &[
            OsStr::new("sign"),
            exchange.as_os_str(),
            kept(&credentials).as_os_str(),
        ],
        Some(&credentials),
    );
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains(
            "refused: the release build's statement is not about exactly the artefacts of its list"
        ),
        "{errors}"
    );
    assert!(matches!(
        transport::give_back(&builder, &exchange),
        Ok(Returned::Answer(_))
    ));
    let outcome = lane_run(&root, (&commit, &build), &outbox, &keys);
    assert!(
        matches!(&outcome, Outcome::Refused(Refusal::Rejected(said))
            if said.contains("the signer refused: the release build's statement is not about exactly the artefacts of its list")),
        "{outcome:?}"
    );
    // The refusal stays the commit's answer, said by every run (detect and
    // warn): asked again, the same build is answered the same way. A later
    // commit's request replaces it; here a person clears it, and the same
    // commit, asked again, is signed.
    let again = lane_run(&root, (&commit, &build), &outbox, &keys);
    assert!(
        matches!(&again, Outcome::Refused(Refusal::Rejected(_))),
        "{again:?}"
    );
    fs::remove_dir_all(outbox.join(ANSWER)).expect("cleared by a person");
    assert!(matches!(
        lane_run(&root, (&commit, &build), &outbox, &keys),
        Outcome::Requested
    ));
    assert!(matches!(
        transport::fetch(&builder, &exchange, SystemTime::now()),
        Ok(Fetched::Request(_))
    ));
    let (status, _, errors) = signer(
        &[
            OsStr::new("sign"),
            exchange.as_os_str(),
            kept(&credentials).as_os_str(),
        ],
        Some(&credentials),
    );
    assert_eq!(status, Some(0), "{errors}");
    assert!(matches!(
        transport::give_back(&builder, &exchange),
        Ok(Returned::Answer(_))
    ));
    assert!(matches!(
        lane_run(&root, (&commit, &build), &outbox, &keys),
        Outcome::Signed(_)
    ));
}

/// A request in `exchange`, made by hand as the transport lays one:
/// `commit`, and the release VM's build of `listed`. Its build's directory,
/// for a test to change.
fn handed(exchange: &Path, commit: &str, listed: &[Entry]) -> PathBuf {
    let request = exchange.join(REQUEST);
    fs::create_dir_all(&request).expect("made");
    fs::write(request.join(KIND), format!("{}\n", Request::SIGN_RELEASE)).expect("written");
    fs::write(request.join(COMMIT), format!("{commit}\n")).expect("written");
    let made = release_build(&request, commit, listed);
    moved(
        Name::path(&made),
        Name::path(&request.join(BUILD)),
        Existing::Refused,
    )
    .expect("moved");
    request.join(BUILD)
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

/// Verifies: REQ-SIGN-160. Technique: state transition, partition. Oracle: the
/// exchange module's protocol.
#[test]
fn the_signer_checks_for_itself_and_signs_nothing_it_was_not_given_to_check() {
    // State transitions of the seam: no request; a request whose list is
    // not the one its statement attests, whose list is no list, which names
    // no commit -- each refused, the refusal and the commit it names (where
    // it names one) the whole answer; a file planted where the answer is
    // made gives way. Oracle: the exchange module's protocol.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (_, _, signing) = key(directory.path(), "release", 7);
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    assert!(matches!(
        seam::sign(&exchange, &signing),
        Ok(Answer::Nothing)
    ));
    let refused = |exchange: &Path, names: &[&str]| {
        let answer = exchange.join(ANSWER);
        assert_eq!(names_in(&answer), names);
        fs::read_to_string(answer.join(REFUSED)).expect("the refusal")
    };
    let build = handed(&exchange, NAMED, &entries(&[(PACKAGE, A)]));
    fs::write(build.join(SUMS), listing(&entries(&[(PACKAGE, B)]))).expect("written");
    let answer = seam::sign(&exchange, &signing).expect("answered");
    assert!(
        matches!(
            answer,
            Answer::Refused(Refused::Unreleased(Unreleased::Unattested(
                Unattested::Subjects {
                    side: Side::Release
                }
            )))
        ),
        "{answer:?}"
    );
    assert_eq!(
        refused(&exchange, &[COMMIT, REFUSED]),
        "the release build's statement is not about exactly the artefacts of its list, with their sums\n"
    );
    assert_eq!(
        fs::read_to_string(exchange.join(ANSWER).join(COMMIT)).expect("read"),
        format!("{NAMED}\n")
    );
    assert!(!exchange.join(REQUEST).exists());
    assert!(!exchange.join(SIGNING).exists());
    // The answer is moved into place open to the exchange's group, with no
    // set-group-ID bit the signer's unit refuses to set.
    assert_eq!(
        fs::metadata(exchange.join(ANSWER))
            .expect("there")
            .permissions()
            .mode()
            & 0o7777,
        0o770
    );

    let build = handed(&exchange, NAMED, &entries(&[(PACKAGE, A)]));
    fs::write(build.join(SUMS), "").expect("written");
    let answer = seam::sign(&exchange, &signing).expect("answered");
    assert!(
        matches!(
            answer,
            Answer::Refused(Refused::Unreleased(Unreleased::List { .. }))
        ),
        "{answer:?}"
    );
    assert!(
        refused(&exchange, &[COMMIT, REFUSED])
            .starts_with("the release build's SHA256SUMS is not a list of sums")
    );

    fs::write(exchange.join(format!("{ANSWER}.part")), "planted").expect("written");
    handed(&exchange, "main", &entries(&[(PACKAGE, A)]));
    assert!(matches!(
        seam::sign(&exchange, &signing),
        Ok(Answer::Refused(Refused::Unreleased(Unreleased::NoCommit)))
    ));
    assert_eq!(
        refused(&exchange, &[REFUSED]),
        "the request names no commit\n"
    );
}

/// Verifies: REQ-SIGN-210. Technique: state transition -- the signer
/// stopped after each of its steps, then started again. Oracle: docs/ci.md,
/// "The release's exchange": what a stopped signer left is taken up again
/// by the signer at its next start, never by a person.
#[test]
fn a_signer_stopped_between_any_two_of_its_steps_takes_its_request_up_again_at_its_next_start() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (_, _, signing) = key(directory.path(), "release", 7);
    let listed = entries(&[(PACKAGE, A)]);
    // Each stop leaves what the step before it made: the request taken;
    // the answer begun, a part of it written; the answer moved into place,
    // the request taken not yet removed; and, as no transport hands one
    // while a request is taken, a newer request beside it all the same.
    let taken = |exchange: &Path| {
        handed(exchange, NAMED, &listed);
        moved(
            Name::path(&exchange.join(REQUEST)),
            Name::path(&exchange.join(SIGNING)),
            Existing::Refused,
        )
        .expect("taken");
    };
    for stop in ["taken", "answer begun", "answered", "a newer request"] {
        let exchange = directory.path().join(stop);
        fs::create_dir_all(&exchange).expect("made");
        taken(&exchange);
        match stop {
            "answer begun" => {
                let part = exchange.join(format!("{ANSWER}.part"));
                fs::create_dir(&part).expect("made");
                fs::write(part.join(SUMS), "half").expect("written");
            }
            "answered" => {
                fs::create_dir(exchange.join(ANSWER)).expect("made");
                fs::write(exchange.join(ANSWER).join(COMMIT), format!("{NAMED}\n"))
                    .expect("written");
            }
            "a newer request" => {
                handed(&exchange, OTHER, &listed);
            }
            _ => {}
        }
        let answer = seam::sign(&exchange, &signing).expect("answered");
        let names = names_in(&exchange);
        match stop {
            "answered" => {
                assert!(matches!(answer, Answer::Nothing), "{stop}: {answer:?}");
                assert_eq!(names_in(&exchange.join(ANSWER)), [COMMIT], "{stop}");
            }
            "a newer request" => {
                assert!(
                    matches!(&answer, Answer::Signed(commit) if commit == OTHER),
                    "{stop}: {answer:?}"
                );
            }
            _ => {
                assert!(
                    matches!(&answer, Answer::Signed(commit) if commit == NAMED),
                    "{stop}: {answer:?}"
                );
                assert!(
                    names_in(&exchange.join(ANSWER)).contains(&format!("{SUMS}.sig")),
                    "{stop}"
                );
            }
        }
        assert_eq!(names, [ANSWER], "{stop}: nothing else is left");
    }
}

/// Verifies: REQ-SIGN-161, REQ-SIGN-160. Technique: invariant, metamorphic.
/// Oracle: the same inputs, the same bytes.
#[test]
fn checks_txt_is_the_same_bytes_for_the_same_request_and_nothing_where_one_thing_differs() {
    // Invariant (the coordinator's ruling (c)): the same inputs give the
    // same CHECKS.txt; metamorphic: one changed digest, commit,
    // surroundings or run writes nothing and signs nothing.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (_, _, signing) = key(directory.path(), "release", 7);
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    let listed = entries(&[(PACKAGE, A)]);
    let checks = || {
        handed(&exchange, NAMED, &listed);
        let answer = seam::sign(&exchange, &signing).expect("answered");
        assert!(
            matches!(&answer, Answer::Signed(commit) if commit == NAMED),
            "{answer:?}"
        );
        fs::read(exchange.join(ANSWER).join(CHECKS)).expect("CHECKS.txt")
    };
    assert_eq!(checks(), checks());

    for case in ["digest", "commit", "surroundings", "run"] {
        let build = handed(&exchange, NAMED, &listed);
        match case {
            "digest" => {
                fs::write(build.join(SUMS), listing(&entries(&[(PACKAGE, B)]))).expect("written");
            }
            "commit" => restated(&build, |said| {
                OTHER.clone_into(&mut said.predicate.build_definition.external_parameters.commit);
            }),
            "surroundings" => restated(&build, |said| {
                "changed".clone_into(
                    &mut said
                        .predicate
                        .build_definition
                        .internal_parameters
                        .environment,
                );
            }),
            _ => restated(&build, |said| {
                said.predicate
                    .build_definition
                    .internal_parameters
                    .tested_by = None;
            }),
        }
        let answer = seam::sign(&exchange, &signing).expect("answered");
        assert!(matches!(answer, Answer::Refused(_)), "{case}: {answer:?}");
        assert_eq!(
            names_in(&exchange.join(ANSWER)),
            [COMMIT, REFUSED],
            "{case}"
        );
    }
}

/// A list of sums, one to five artefacts.
fn lists() -> impl Strategy<Value = Vec<Entry>> {
    prop::collection::btree_map("[a-z0-9][a-z0-9._~+-]{0,12}", "[0-9a-f]{64}", 1..5).prop_map(
        |map| {
            map.into_iter()
                .map(|(name, digest)| Entry {
                    name,
                    digest: Digest::of_text(&digest).expect("a digest"),
                })
                .collect()
        },
    )
}

proptest! {
    // Each case makes two composite signatures: sixteen cases keep the
    // property within seconds.
    #![proptest_config(atomos_testkit::properties::with_cases(16))]

    /// Verifies: REQ-SIGN-160, REQ-SIGN-206. Technique: property over
    /// lists. Oracle: the composite's verification of the list's bytes.
    #[test]
    fn what_the_signer_signs_is_exactly_the_list_its_build_attests(
        attested in lists(),
        other in lists(),
        same in proptest::bool::ANY,
    ) {
        // Invariant: a request's statement attests `attested`, its list is
        // `listed`; signed exactly where the list is the one attested, and
        // then the signed bytes are the list's, verified under the list's
        // namespace by the public half.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (_, _, signing) = key(directory.path(), "release", 7);
        let listed = if same { attested.clone() } else { other };
        let exchange = directory.path().join("exchange");
        let build = handed(&exchange, NAMED, &attested);
        fs::write(build.join(SUMS), listing(&listed)).expect("written");
        let answer = seam::sign(&exchange, &signing).expect("answered");
        let (attested, listed) = (listing(&attested), listing(&listed));
        let signed = exchange.join(ANSWER).join(SUMS);
        if attested == listed {
            prop_assert!(matches!(answer, Answer::Signed(_)), "{:?}", answer);
            prop_assert_eq!(fs::read(&signed).expect("read"), listed.clone());
            let signature = fs::read(exchange.join(ANSWER).join("SHA256SUMS.sig")).expect("read");
            prop_assert!(signing.public().verify(Namespace::ReleaseSums, &listed, &signature));
        } else {
            prop_assert!(
                matches!(
                    answer,
                    Answer::Refused(Refused::Unreleased(Unreleased::Unattested(Unattested::Subjects { side: Side::Release })))
                ),
                "{:?}",
                answer
            );
            prop_assert_eq!(names_in(&exchange.join(ANSWER)), [COMMIT, REFUSED]);
        }
    }
}

/// Verifies: REQ-SIGN-205, REQ-SIGN-206. Technique: partition of forgeries.
/// Oracle: the verify module's checks.
#[test]
fn a_forged_answer_is_rejected_by_the_verifier_naming_what_is_wrong() {
    // Partition of forgeries of a signed answer (the verify module's
    // checks, in order): another list, another CHECKS.txt, a signature
    // under the other namespace, an answer of another commit, an oversized
    // refusal, an empty answer; and the true answer verified.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (_, _, signing) = key(directory.path(), "release", 7);
    let listed = entries(&[(PACKAGE, A)]);
    let exchange = directory.path().join("exchange");
    let build = release_build(&directory.path().join("build"), NAMED, &listed);
    handed(&exchange, NAMED, &listed);
    assert!(matches!(
        seam::sign(&exchange, &signing),
        Ok(Answer::Signed(_))
    ));
    let answer = exchange.join(ANSWER);
    let public = signing.public();
    assert!(verify::checked(&answer, &build, NAMED, &public).is_ok());
    let forged = |name: &str, change: &dyn Fn(&Path)| {
        let copy = directory.path().join(name);
        fs::create_dir_all(&copy).expect("made");
        for entry in fs::read_dir(&answer).expect("read") {
            let entry = entry.expect("an entry");
            fs::copy(entry.path(), copy.join(entry.file_name())).expect("copied");
        }
        change(&copy);
        verify::checked(&copy, &build, NAMED, &public).expect_err("forged")
    };
    let rejected = forged("another-list", &|copy| {
        fs::write(copy.join(SUMS), listing(&entries(&[(PACKAGE, B)]))).expect("written");
    });
    assert!(
        matches!(&rejected, Rejected::Another(name) if name == SUMS),
        "{rejected:?}"
    );
    let rejected = forged("another-checks", &|copy| {
        fs::write(copy.join(CHECKS), "forged\n").expect("written");
    });
    assert!(
        matches!(&rejected, Rejected::Another(name) if name == CHECKS),
        "{rejected:?}"
    );
    let rejected = forged("swapped", &|copy| {
        let sums = fs::read(copy.join("SHA256SUMS.sig")).expect("read");
        let checks = fs::read(copy.join("CHECKS.txt.sig")).expect("read");
        fs::write(copy.join("SHA256SUMS.sig"), checks).expect("written");
        fs::write(copy.join("CHECKS.txt.sig"), sums).expect("written");
    });
    assert!(
        matches!(&rejected, Rejected::Unverified(name) if name == SUMS),
        "{rejected:?}"
    );
    let rejected = forged("another-commit", &|copy| {
        fs::write(copy.join(COMMIT), format!("{OTHER}\n")).expect("written");
    });
    assert!(
        matches!(&rejected, Rejected::Commit { answered, asked } if answered == OTHER && asked == NAMED),
        "{rejected:?}"
    );
    let longest = usize::try_from(LONGEST_FILE).expect("a length");
    let rejected = forged("oversized-refusal", &|copy| {
        fs::write(copy.join(REFUSED), vec![b'x'; longest + 1]).expect("written");
    });
    assert!(
        matches!(&rejected, Rejected::Unreleased(Unreleased::Oversized { path }) if path.ends_with(REFUSED)),
        "{rejected:?}"
    );
    let empty = directory.path().join("empty");
    fs::create_dir_all(&empty).expect("made");
    assert!(matches!(
        verify::checked(&empty, &build, NAMED, &public),
        Err(Rejected::Unreleased(Unreleased::Unread { .. }))
    ));
}

/// Verifies: REQ-SIGN-203. Technique: partition, boundary. Oracle: the
/// program's documented exit statuses.
#[test]
fn the_program_answers_each_command_and_refuses_what_it_is_not_given() {
    // Partition of the command line and the program's surroundings
    // (main.rs's exit statuses: 0 done, 1 refused or failed, 2 no
    // request, 3 usage): a usage error; `sign` without its unit's
    // credentials, with a key open to others, and with no request; `public`
    // giving the seed's public half.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (credentials, keys, signing) = key(directory.path(), "release", 7);
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    let source = kept(&credentials);
    let (status, _, errors) = signer(&[OsStr::new("publish")], None);
    assert_eq!(status, Some(3));
    assert!(
        errors.contains(
            "usage: atomos-release-signer sign <exchange> <key-file> | public <key-file> | verify"
        ),
        "{errors}"
    );
    let (status, _, errors) = signer(&[OsStr::new("sign"), exchange.as_os_str()], None);
    assert_eq!(status, Some(3), "the key file not named: {errors}");
    let (status, _, errors) = signer(
        &[OsStr::new("sign"), exchange.as_os_str(), source.as_os_str()],
        None,
    );
    assert_eq!(status, Some(1));
    assert!(
        errors.contains("no CREDENTIALS_DIRECTORY: the signer runs as its unit"),
        "{errors}"
    );
    let (status, _, errors) = signer(
        &[
            OsStr::new("sign"),
            exchange.as_os_str(),
            kept(&credentials).as_os_str(),
        ],
        Some(&credentials),
    );
    assert_eq!(status, Some(2));
    assert!(errors.contains("no request to sign"), "{errors}");
    let exposed = directory.path().join("exposed");
    fs::create_dir_all(&exposed).expect("made");
    fs::copy(credentials.join(CREDENTIAL), exposed.join(CREDENTIAL)).expect("copied");
    fs::copy(
        credentials.join(verdict::CREDENTIAL),
        exposed.join(verdict::CREDENTIAL),
    )
    .expect("copied");
    fs::set_permissions(exposed.join(CREDENTIAL), fs::Permissions::from_mode(0o644)).expect("mode");
    let (status, _, errors) = signer(
        &[OsStr::new("sign"), exchange.as_os_str(), source.as_os_str()],
        Some(&exposed),
    );
    assert_eq!(status, Some(1));
    assert!(
        errors.contains("is open to others than its owner (mode 0644)"),
        "{errors}"
    );
    // The file the owner keeps open to others, its copy the unit's alone
    // as the manager makes it (systemd.exec(5), `LoadCredential=`).
    let open = directory.path().join("open.key");
    fs::copy(&source, &open).expect("copied");
    fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).expect("mode");
    let (status, _, errors) = signer(
        &[OsStr::new("sign"), exchange.as_os_str(), open.as_os_str()],
        Some(&credentials),
    );
    assert_eq!(status, Some(1));
    assert!(
        errors.contains("open.key is open to others than its owner (mode 0644)"),
        "{errors}"
    );

    let (status, output, errors) = signer(
        &[OsStr::new("public"), source.as_os_str()],
        Some(&credentials),
    );
    assert_eq!(status, Some(0), "{errors}");
    let public = PublicKey::read_pem(&output).expect("a public half");
    assert_eq!(public.fingerprint(), signing.public().fingerprint());
    assert_eq!(output, fs::read(keys.join(PUBLIC_KEY)).expect("read"));
    let (status, _, errors) = signer(&[OsStr::new("public"), source.as_os_str()], None);
    assert_eq!(status, Some(1));
    assert!(errors.contains("no CREDENTIALS_DIRECTORY"), "{errors}");
}

/// Verifies: REQ-SIGN-208, REQ-SIGN-203. Technique: partition -- the
/// verdict's key not configured, the key's file another account's than
/// root's. Oracle: D-20261223-0229 as the coordinator ruled it on
/// 2026-12-27, and the key's rule (docs/releases.md, "The release key").
#[test]
fn the_program_signs_nothing_without_the_verdict_s_key_or_with_a_key_not_root_s() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (credentials, _, _) = key(directory.path(), "release", 7);
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    let source = kept(&credentials);
    // No tier verdict's key configured beside the release key: nothing
    // done, the request where it was (D-20261223-0229, the coordinator's
    // ruling of 2026-12-27).
    let unconfigured = directory.path().join("unconfigured");
    fs::create_dir_all(&unconfigured).expect("made");
    fs::copy(credentials.join(CREDENTIAL), unconfigured.join(CREDENTIAL)).expect("copied");
    fs::create_dir_all(exchange.join(REQUEST)).expect("made");
    let (status, _, errors) = signer(
        &[OsStr::new("sign"), exchange.as_os_str(), source.as_os_str()],
        Some(&unconfigured),
    );
    assert_eq!(status, Some(1));
    assert!(
        errors.contains("no tier verdict's key is configured"),
        "{errors}"
    );
    assert!(exchange.join(REQUEST).is_dir());
    assert!(!exchange.join(SIGNING).exists());
    fs::remove_dir(exchange.join(REQUEST)).expect("removed");
    // The file the owner keeps another account's than root's: a file of
    // the host's root, which the namespace the program runs in does not
    // map (its owner the overflow account there).
    let (status, _, errors) = signer(
        &[
            OsStr::new("sign"),
            exchange.as_os_str(),
            OsStr::new("/etc/passwd"),
        ],
        Some(&credentials),
    );
    assert_eq!(status, Some(1));
    assert!(
        errors.contains("/etc/passwd is the account ")
            && errors.contains("where it is root's alone"),
        "{errors}"
    );
}

/// Verifies: REQ-SIGN-203, REQ-SIGN-204. Technique: fault injection.
/// Oracle: the program's documented exit statuses.
#[test]
fn the_program_says_what_it_could_not_write_and_which_atomos_made_it() {
    // Fault injection: an exchange the signer may read and not write, a
    // request in it -> nothing answered, what could not be written said,
    // status 1; a part left where the answer is made -> removed. And
    // `--version`, which every program of atomos's answers (decision
    // 0068).
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (credentials, _, _) = key(directory.path(), "release", 7);
    let source = kept(&credentials);
    let (status, version, _) = signer(&[OsStr::new("--version")], None);
    assert_eq!(status, Some(0));
    assert!(
        String::from_utf8_lossy(&version).starts_with("atomos-release-signer "),
        "{}",
        String::from_utf8_lossy(&version)
    );

    let exchange = directory.path().join("exchange");
    fs::create_dir_all(exchange.join(REQUEST)).expect("made");
    fs::set_permissions(&exchange, fs::Permissions::from_mode(0o500)).expect("its mode");
    let (status, _, errors) = signer(
        &[OsStr::new("sign"), exchange.as_os_str(), source.as_os_str()],
        Some(&credentials),
    );
    fs::set_permissions(&exchange, fs::Permissions::from_mode(0o700)).expect("its mode");
    assert_eq!(status, Some(1), "{errors}");
    assert!(errors.contains("could not be written"), "{errors}");
    assert!(exchange.join(REQUEST).is_dir());
    assert!(!exchange.join(ANSWER).exists());
    // A part a signer that stopped left, a file where the answer is made:
    // removed, and the request, which names no commit, refused.
    fs::write(exchange.join("answer.part"), "left\n").expect("written");
    let (status, _, errors) = signer(
        &[OsStr::new("sign"), exchange.as_os_str(), source.as_os_str()],
        Some(&credentials),
    );
    assert_eq!(status, Some(1), "{errors}");
    assert!(errors.contains("refused: "), "{errors}");
    assert!(exchange.join(ANSWER).join(REFUSED).is_file());
    assert!(!exchange.join("answer.part").exists());
}

/// Verifies: REQ-SIGN-205. Technique: partition. Oracle: the program's
/// documented exit statuses.
#[test]
fn the_verifier_refuses_a_public_half_that_is_not_there_or_no_pem() {
    // Partition of the public half `verify` is given: not there, no PEM.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    let words = |key: &Path| {
        vec![
            OsStr::new("verify").to_owned(),
            exchange.as_os_str().to_owned(),
            exchange.as_os_str().to_owned(),
            OsStr::new(NAMED).to_owned(),
            key.as_os_str().to_owned(),
        ]
    };
    let missing = directory.path().join("no-key.pem");
    let arguments = words(&missing);
    let arguments: Vec<&OsStr> = arguments
        .iter()
        .map(std::ffi::OsString::as_os_str)
        .collect();
    let (status, _, errors) = signer(&arguments, None);
    assert_eq!(status, Some(1));
    assert!(errors.contains("no-key.pem could not be read"), "{errors}");
    let garbled = directory.path().join("garbled.pem");
    fs::write(&garbled, "no PEM\n").expect("written");
    let arguments = words(&garbled);
    let arguments: Vec<&OsStr> = arguments
        .iter()
        .map(std::ffi::OsString::as_os_str)
        .collect();
    let (status, _, errors) = signer(&arguments, None);
    assert_eq!(status, Some(1));
    assert!(
        errors.contains("is no public half of a composite key"),
        "{errors}"
    );
}

/// Verifies: REQ-SIGN-203, REQ-SIGN-204. Technique: inspection against the
/// specification. Oracle: decision 0115 as amended 2026-12-26.
#[test]
fn the_units_run_the_signer_with_its_key_alone_and_the_transport_beside_it() {
    // Specification of the signer's host as ci/jobs ships it (decision
    // 0115 §2 as amended 2026-12-26; D-20261223-0652-2; the r30 addendum's
    // LoadCredential= from a root-owned file): the signer's unit runs this
    // program on the exchange, its credential named as the program reads
    // it, with no network and no capability; the path units start it on a
    // request and the return on an answer; the transport's units run its
    // own small program's fetch and return with their own key; the exchange is the
    // group's; and nothing starts the signer before the tier verdict's
    // key is configured (D-20261223-0229).
    let jobs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/jobs");
    let read = |name: &str| fs::read_to_string(jobs.join(name)).expect("the unit");
    let values = |text: &str, key: &str| -> Vec<String> {
        text.lines()
            .filter_map(|line| line.strip_prefix(key))
            .map(str::to_owned)
            .collect()
    };
    let exchange = "/var/lib/atomos-release-sign";
    let service = read("atomos-release-sign.service");
    assert_eq!(
        values(&service, "ExecStart="),
        [format!(
            "/usr/local/libexec/atomos/atomos-release-signer sign {exchange} /etc/atomos/release-key"
        )]
    );
    // The key file the signer holds to the key's rule is the one its
    // copy is loaded from.
    assert_eq!(
        values(&service, "LoadCredential="),
        [
            format!("{CREDENTIAL}:/etc/atomos/release-key"),
            format!(
                "{}:/etc/atomos/release-verdict-key.pem",
                verdict::CREDENTIAL
            )
        ]
    );
    assert_eq!(values(&service, "PrivateNetwork="), ["yes"]);
    assert_eq!(values(&service, "CapabilityBoundingSet="), [""]);
    assert_eq!(values(&service, "DynamicUser="), ["yes"]);
    assert_eq!(values(&service, "ReadWritePaths="), [exchange]);
    assert_eq!(values(&service, "SupplementaryGroups="), ["atomos-release"]);
    // A request, and a request taken and not answered, which the signer
    // takes up again.
    assert_eq!(
        values(&read("atomos-release-sign.path"), "PathExists="),
        [
            format!("{exchange}/{REQUEST}"),
            format!("{exchange}/{SIGNING}")
        ]
    );
    assert_eq!(
        values(&read("atomos-release-return.path"), "PathExists="),
        [format!("{exchange}/{ANSWER}")]
    );
    for (unit, step) in [
        ("atomos-release-fetch.service", "fetch"),
        ("atomos-release-return.service", "return"),
    ] {
        let text = read(unit);
        assert_eq!(
            values(&text, "ExecStart="),
            [format!(
                "/usr/local/libexec/atomos/atomos-release-transport {step} --identity %d/atomos-release-transport-key --known-hosts /etc/atomos/release-known-hosts ${{ATOMOS_RELEASE_BUILDER}} {exchange}"
            )],
            "{unit}"
        );
        assert_eq!(
            values(&text, "LoadCredential="),
            ["atomos-release-transport-key:/etc/atomos/release-transport-key"],
            "{unit}"
        );
        assert_eq!(
            values(&text, "User="),
            ["atomos-release-transport"],
            "{unit}"
        );
    }
    assert!(
        read("tmpfiles.d/atomos-release-sign.conf")
            .lines()
            .any(|line| line == format!("d {exchange} 2770 root atomos-release -"))
    );
}

/// Verifies: REQ-SIGN-207. Technique: partition. Oracle: observation of the
/// dynamic section.
#[test]
fn the_signer_links_debian_s_libraries_and_no_others() {
    // What the one process that holds the release key is linked against
    // (decision 0039): the C library and OpenSSL, through the composite,
    // and nothing else. Oracle: the program's dynamic section.
    let linked = atomos_testkit::linked::read(PROGRAM).expect("the program");
    assert_eq!(linked.loader.as_deref(), Some("ld-linux-x86-64.so.2"));
    assert_eq!(
        linked.libraries,
        [
            "libc.so.6",
            "libcrypto.so.3",
            "libgcc_s.so.1",
            "libssl.so.3"
        ]
    );
}

/// Verifies: REQ-SIGN-207. Technique: exhaustive. Oracle: cargo tree's
/// resolve of the signer alone.
#[test]
fn the_signer_s_dependency_closure_is_the_golden_list() {
    // Specification (archreview-r16 R16-2 (e), r23 R23-3 (1)): the process
    // that opens the release key builds on a small, named closure; any
    // crate it comes to link is a reviewed change of this list. Oracle:
    // `cargo tree`'s resolve of the signer alone, its features as a build
    // of it unifies them, the normal dependencies alone, for the target
    // the signer's host runs. Blessed by ATOMOS_BLESS=1.
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let said = Run::new(env!("CARGO"))
        .args([
            "tree",
            "--locked",
            "--offline",
            "--package",
            "atomos-release-signer",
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
    // Each line a package as `name vX.Y.Z`, a path's after it, and `(*)`
    // where it was listed before; the signer itself first.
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
