// SPDX-License-Identifier: Apache-2.0

//! The release signer end to end (decision 0115 as amended on 2026-12-24
//! and 2026-12-28; the owner, 2026-12-23 06:52 and 2026-12-27 15:26,
//! D-20261223-0652-2, D-20261227-1526-9; Q-410): the lane on a publishing
//! builder of the test's own (`atomos_ci::release::lane`), the request and
//! the answer carried between its outbox and the signer's exchange as the
//! owner carries them -- copied whole under a part's name, then moved to
//! their own -- the signer as the program its unit runs,
//! `atomos-release-signer sign`, with a key seed of the test's own in its
//! credentials directory -- never the project's -- the lane taking the
//! answer by the same program's `verify` and laying the signed release out,
//! and that directory served by a plain static web server and checked by a
//! client that knows the public half alone. The seam's own refusals and the
//! verifier's on forged answers are held through the library; the units
//! that run the program are read as they ship in `ci/jobs/`.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use atomos_ci::process::Program;
use atomos_ci::release::held::FEATURES;
use atomos_ci::release::lane::{self, Asked, Outcome, PUBLIC_KEY, Refusal};
use atomos_cryptography::signature::{Namespace, PublicKey, SigningKey};
use atomos_release_record::checks::CHECKS;
use atomos_release_record::exchange::{
    ANSWER, BUILD, COMMIT, KIND, LONGEST_FILE, REFUSED, REQUEST, Request, SIGNING, Unreleased, part,
};
use atomos_release_record::provenance::{Made, STATEMENT_FILE, Side, Statement, Unattested};
use atomos_release_record::sums::{Digest, Entry, SUMS};
use atomos_release_signer::key::CREDENTIAL;
use atomos_release_signer::seam::{self, Answer, Refused};
use atomos_release_signer::verify::{self, Rejected};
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

/// The publishing builder's outbox in `directory`.
fn outbox_at(directory: &Path) -> PathBuf {
    let outbox = directory.join("builder-outbox");
    fs::create_dir_all(&outbox).expect("made");
    outbox
}

/// The directory `from` carried as the owner carries it to the directory
/// `into` names: copied whole under its part's name beside `into`, then
/// moved to `into` (docs/releases.md, "Signing a release"), so that its
/// reader never sees half of it. A request or an answer holds files and
/// one directory of files.
fn carried(from: &Path, into: &Path) {
    let staged = into.with_file_name(part(&into.file_name().expect("a name").to_string_lossy()));
    copied(from, &staged);
    moved(Name::path(&staged), Name::path(into), Existing::Refused).expect("moved into place");
}

/// The directory `from` copied to `to`, its files and directories below it.
fn copied(from: &Path, to: &Path) {
    fs::create_dir(to).expect("made");
    for entry in fs::read_dir(from).expect("read") {
        let entry = entry.expect("an entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("its type").is_dir() {
            copied(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copied");
        }
    }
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
    })
    .expect("the outbox is writable")
}

/// The signer run on `exchange` as its unit runs it, with the key in
/// `credentials`: its status and what it said.
fn signed_in(exchange: &Path, credentials: &Path) -> (Option<i32>, String) {
    let (status, _, errors) = signer(
        &[
            OsStr::new("sign"),
            exchange.as_os_str(),
            kept(credentials).as_os_str(),
        ],
        Some(credentials),
    );
    (status, errors)
}

/// The whole way of a release's signature: the lane asks, the owner
/// carries the request to the signing computer, the signer signs as its
/// unit runs it, the owner carries the answer back, and the lane takes it.
/// What the lane's second run came to, and the outbox.
fn signed_end_to_end(
    root: &Path,
    (commit, build): (&str, &Path),
    (credentials, keys): (&Path, &Path),
    place: &Path,
) -> (Outcome, PathBuf) {
    let outbox = outbox_at(place);
    let exchange = place.join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    let asked = lane_run(root, (commit, build), &outbox, keys);
    assert!(
        matches!(&asked, Outcome::Requested(request) if *request == outbox.join(REQUEST)),
        "{asked:?}"
    );
    // Asked again before the owner came: it waits, as long as it takes.
    let again = lane_run(root, (commit, build), &outbox, keys);
    assert!(
        matches!(&again, Outcome::Waiting(request) if *request == outbox.join(REQUEST)),
        "{again:?}"
    );
    carried(&outbox.join(REQUEST), &exchange.join(REQUEST));
    let (status, errors) = signed_in(&exchange, credentials);
    assert!(matches!(status, Some(0 | 1)), "{status:?}: {errors}");
    assert!(!exchange.join(REQUEST).exists());
    assert!(!exchange.join(SIGNING).exists());
    carried(&exchange.join(ANSWER), &outbox.join(ANSWER));
    (lane_run(root, (commit, build), &outbox, keys), outbox)
}

/// SHA-256 of the file at `path`, by the driver's one (held to FIPS
/// 180-4's vectors in its own tests), as a list writes it.
fn sha256(path: &Path) -> String {
    atomos_ci::digest::of_file(path).expect("read")
}

/// The release VM's build of `commit` in `directory`, its artefacts the
/// files `files` -- each a name and its bytes -- listed by their SHA-256
/// ([`sha256`]): a build whose list names what it holds, which
/// the lane lays out once it is signed. The build's directory and its
/// list's entries.
fn release_build_of(
    directory: &Path,
    commit: &str,
    files: &[(&str, &[u8])],
) -> (PathBuf, Vec<Entry>) {
    let place = directory.join(RELEASE_VM);
    fs::create_dir_all(&place).expect("made");
    let listed: Vec<Entry> = files
        .iter()
        .map(|(name, bytes)| {
            let path = place.join(name);
            fs::write(&path, bytes).expect("written");
            Entry {
                name: (*name).to_owned(),
                digest: Digest::of_text(&sha256(&path)).expect("a digest"),
            }
        })
        .collect();
    (release_build(directory, commit, &listed), listed)
}

/// The artefacts of the tests' signed releases: a package and its bill.
const ARTEFACTS: [(&str, &[u8]); 2] = [
    (PACKAGE, b"the package's bytes\n"),
    (BILL, b"{\"bomFormat\": \"CycloneDX\"}\n"),
];

/// The mode of `path`'s permissions.
fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("there").permissions().mode() & 0o7777
}

/// Verifies: REQ-SIGN-206, REQ-SIGN-205, REQ-SIGN-204, REQ-SIGN-218,
/// REQ-SIGN-161. Technique: state transition, end to end. Oracle:
/// the SHA-256 of each file read back and the composite's verification
/// under each namespace.
#[test]
fn a_release_build_that_attests_its_commit_is_signed_end_to_end_and_laid_out_whole() {
    // Specification (decision 0115 as amended 2026-12-28; D-20261227-1526-9;
    // Q-410; the composite's forms, decision 0353): the one build asked for
    // by the lane, the request carried to the signing computer, signed by
    // the signer's program, the answer carried back, taken by the lane and
    // the release laid out whole for the web space. Oracles: the SHA-256 of
    // each file read back, for the statement's sum in CHECKS.txt and for
    // each artefact laid out, and the composite's own verification under
    // each namespace -- the list's signature verifies as a list's and not
    // as CHECKS.txt's, and the other way round.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (build, listed) = release_build_of(directory.path(), &commit, &ARTEFACTS);
    let (credentials, keys, signing) = key(directory.path(), "release", 7);
    let (outcome, outbox) = signed_end_to_end(
        &root,
        (&commit, &build),
        (&credentials, &keys),
        &directory.path().join("way"),
    );
    let Outcome::Signed(release) = outcome else {
        panic!("not signed: {outcome:?}");
    };
    assert_eq!(release, outbox.join(lane::RELEASE));
    let published = format!("provenance.{RELEASE_VM}.json");
    assert_eq!(
        names_in(&release),
        [
            "CHECKS.txt",
            "CHECKS.txt.sig",
            "SHA256SUMS",
            "SHA256SUMS.sig",
            BILL,
            PACKAGE,
            published.as_str(),
        ]
    );
    // What the web space serves is everyone's to read and the lane's alone
    // to write; the request, answered, is gone; the answer stays the
    // outbox's record until the next request.
    assert_eq!(mode(&release), 0o755);
    for name in names_in(&release) {
        assert_eq!(mode(&release.join(&name)), 0o644, "{name}");
    }
    assert!(!outbox.join(REQUEST).exists());
    assert!(outbox.join(ANSWER).is_dir());
    assert!(!outbox.join(part(lane::RELEASE)).exists());
    for entry in &listed {
        assert_eq!(
            sha256(&release.join(&entry.name)),
            entry.digest.as_str(),
            "{}",
            entry.name
        );
    }
    assert_eq!(
        fs::read(release.join(SUMS)).expect("read"),
        fs::read(build.join(SUMS)).expect("read")
    );
    let checks = fs::read_to_string(release.join(CHECKS)).expect("CHECKS.txt");
    let statement = release.join(&published);
    assert_eq!(
        fs::read_to_string(&statement).expect("published"),
        fs::read_to_string(build.join(STATEMENT_FILE)).expect("written")
    );
    assert!(
        checks.contains(&format!(
            "  Its statement: {published}, SHA-256 {}\n",
            sha256(&statement)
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
        let bytes = fs::read(release.join(name)).expect("read");
        let signature = fs::read(release.join(format!("{name}.sig"))).expect("read");
        assert!(public.verify(own, &bytes, &signature), "{name}");
        assert!(
            !public.verify(other, &bytes, &signature),
            "{name} under another namespace"
        );
    }
    // Asked again, the same answer lays the same release out again: a run
    // after the laying finds nothing changed.
    let before: Vec<Vec<u8>> = names_in(&release)
        .iter()
        .map(|name| fs::read(release.join(name)).expect("read"))
        .collect();
    let keys_again = keys.clone();
    assert!(matches!(
        lane_run(&root, (&commit, &build), &outbox, &keys_again),
        Outcome::Signed(_)
    ));
    let after: Vec<Vec<u8>> = names_in(&release)
        .iter()
        .map(|name| fs::read(release.join(name)).expect("read"))
        .collect();
    assert_eq!(before, after);
}

/// `name` fetched from `served` by a plain client, `curl`, as a machine
/// takes a file from ordinary web space: its bytes.
fn fetched(served: &atomos_testkit::served::Served, name: &str) -> Vec<u8> {
    let said = Run::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            "60",
            &format!("{}/{name}", served.root()),
        ])
        .timeout(Timeout::Answer)
        .output()
        .expect("curl ran");
    assert!(
        said.status.success(),
        "{name}: {}",
        String::from_utf8_lossy(&said.stderr)
    );
    said.stdout
}

/// Verifies: REQ-SIGN-218, REQ-SIGN-206. Technique: end to end, scenario.
/// Oracle: the one check of a published release (`verify::signed`) with
/// the published public half alone, and the SHA-256 of each file fetched.
#[test]
fn a_laid_out_release_is_taken_whole_from_a_plain_static_web_server_by_its_public_half_alone() {
    // Scenario (D-20261227-1526-9: plain files on ordinary web space, no
    // program of atomos's there): the laid-out directory, copied as it is,
    // served by a plain static file server that knows nothing of releases;
    // a client that knows only the server's address and the release key's
    // public half fetches the list, its signature, CHECKS.txt and its
    // signature, the statement and every artefact the list names, and
    // takes the release only where each signature verifies under its own
    // namespace and each artefact is the one the signed list names. The
    // same client refuses the same release where one artefact on the web
    // space is another's.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (build, _) = release_build_of(directory.path(), &commit, &ARTEFACTS);
    let (credentials, keys, signing) = key(directory.path(), "release", 7);
    let (outcome, _) = signed_end_to_end(
        &root,
        (&commit, &build),
        (&credentials, &keys),
        &directory.path().join("way"),
    );
    let Outcome::Signed(release) = outcome else {
        panic!("not signed: {outcome:?}");
    };
    let web = directory.path().join("web-space").join(VERSION);
    fs::create_dir_all(web.parent().expect("the web space")).expect("made");
    copied(&release, &web);
    let served = atomos_testkit::served::Served::start(&web);
    let public = PublicKey::read_pem(&fs::read(keys.join(PUBLIC_KEY)).expect("the public half"))
        .expect("a public half");
    assert_eq!(public.fingerprint(), signing.public().fingerprint());
    // The client: every file beside the artefacts fetched into a
    // directory of its own, the release read from the fetched list and
    // statement and held to the commit the statement names, checked by the
    // one check of a published release's files and signatures
    // (`verify::signed`); then every artefact the list names fetched and
    // held to its sum there.
    let taken = |served: &atomos_testkit::served::Served| -> Result<Vec<String>, String> {
        let place = directory.path().join("fetched");
        if place.exists() {
            fs::remove_dir_all(&place).expect("removed");
        }
        fs::create_dir_all(&place).expect("made");
        let statement_file = format!("provenance.{RELEASE_VM}.json");
        for name in [
            SUMS.to_owned(),
            format!("{SUMS}.sig"),
            CHECKS.to_owned(),
            format!("{CHECKS}.sig"),
            statement_file.clone(),
        ] {
            fs::write(place.join(&name), fetched(served, &name)).expect("written");
        }
        let list = fs::read(place.join(SUMS)).expect("read");
        let sums = atomos_release_record::sums::Sums::read(&list).map_err(|_| "a list")?;
        let statement = atomos_release_record::provenance::Statement::read(
            &fs::read_to_string(place.join(&statement_file)).expect("read"),
        )
        .map_err(|_| "a statement")?;
        let commit = statement.commit().to_owned();
        let release = atomos_release_record::provenance::released(sums, statement, &commit)
            .map_err(|unattested| atomos_error::said(&unattested))?;
        atomos_release_signer::verify::signed(&place, &release, &public)
            .map_err(|rejected| atomos_error::said(&rejected))?;
        let mut taken = Vec::new();
        for entry in release.entries() {
            let bytes = fetched(served, &entry.name);
            fs::write(place.join(&entry.name), &bytes).expect("written");
            if sha256(&place.join(&entry.name)) != entry.digest.as_str() {
                return Err(entry.name.clone());
            }
            taken.push(entry.name.clone());
        }
        Ok(taken)
    };
    assert_eq!(
        taken(&served),
        Ok(vec![BILL.to_owned(), PACKAGE.to_owned()])
    );
    assert!(served.fetched(SUMS) >= 1);
    // One artefact on the web space replaced by another's bytes: the list
    // and its signature still verify, and the artefact is refused by name.
    fs::write(web.join(PACKAGE), b"another package\n").expect("replaced");
    assert_eq!(taken(&served), Err(PACKAGE.to_owned()));
    // CHECKS.txt's signature on the web space replaced by the list's: the
    // one check refuses it, each signature bound to its own file.
    fs::copy(
        web.join(format!("{SUMS}.sig")),
        web.join(format!("{CHECKS}.sig")),
    )
    .expect("copied");
    let why = taken(&served).expect_err("refused");
    assert!(why.contains("CHECKS.txt"), "{why}");
}

/// Verifies: REQ-SIGN-205, REQ-SIGN-218. Technique: fault injection. Oracle:
/// the signed list, as a user checks the artefacts against it.
#[test]
fn an_artefact_changed_after_its_request_is_refused_and_nothing_is_laid_out() {
    // Fault injection: the request asked about the build as it was; the
    // package in the build's directory changed before the answer came back.
    // The answer verifies -- it signs the list the request carried -- and
    // the lane lays nothing out, naming the copies' sums.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (build, _) = release_build_of(directory.path(), &commit, &ARTEFACTS);
    let (credentials, keys, _) = key(directory.path(), "release", 7);
    let place = directory.path().join("way");
    let outbox = outbox_at(&place);
    let exchange = place.join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    assert!(matches!(
        lane_run(&root, (&commit, &build), &outbox, &keys),
        Outcome::Requested(_)
    ));
    carried(&outbox.join(REQUEST), &exchange.join(REQUEST));
    let (status, errors) = signed_in(&exchange, &credentials);
    assert_eq!(status, Some(0), "{errors}");
    carried(&exchange.join(ANSWER), &outbox.join(ANSWER));
    fs::write(build.join(PACKAGE), b"another package\n").expect("changed");
    let outcome = lane_run(&root, (&commit, &build), &outbox, &keys);
    assert!(
        matches!(&outcome, Outcome::Refused(Refusal::Altered { said }) if said.contains(PACKAGE)),
        "{outcome:?}"
    );
    assert!(!outbox.join(lane::RELEASE).exists());
    assert!(!outbox.join(part(lane::RELEASE)).exists());
    assert!(outbox.join(REQUEST).is_dir());
}

/// Verifies: REQ-SIGN-205. Technique: fault injection. Oracle: the composite's
/// verification by the published public half.
#[test]
fn a_signature_by_a_key_that_is_not_the_project_s_is_refused_by_the_lane() {
    // The signing computer holds another key than the public half the
    // repository keeps: signed, carried back, and refused by the lane's
    // verifier as no release, naming the list's signature.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (root, commit) = repository(directory.path(), Some(ROOTED));
    let (build, _) = release_build_of(directory.path(), &commit, &ARTEFACTS);
    let (credentials, _, _) = key(directory.path(), "held", 7);
    let (_, published, _) = key(directory.path(), "published", 8);
    let (outcome, outbox) = signed_end_to_end(
        &root,
        (&commit, &build),
        (&credentials, &published),
        &directory.path().join("way"),
    );
    assert!(
        matches!(&outcome, Outcome::Refused(Refusal::Rejected(said))
            if said == "[release-signer-answer-rejected] atomos-release-signer: the signature of SHA256SUMS does not verify with the release key's public half"),
        "{outcome:?}"
    );
    assert!(!outbox.join(lane::RELEASE).exists());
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
    let (build, _) = release_build_of(directory.path(), &commit, &ARTEFACTS);
    let (credentials, keys, _) = key(directory.path(), "release", 7);
    let place = directory.path().join("way");
    let outbox = outbox_at(&place);
    let exchange = place.join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    assert!(matches!(
        lane_run(&root, (&commit, &build), &outbox, &keys),
        Outcome::Requested(_)
    ));
    fs::write(
        outbox.join(REQUEST).join(BUILD).join(SUMS),
        listing(&entries(&[(PACKAGE, B)])),
    )
    .expect("written");
    carried(&outbox.join(REQUEST), &exchange.join(REQUEST));
    let (status, errors) = signed_in(&exchange, &credentials);
    assert_eq!(status, Some(1), "{errors}");
    assert!(
        errors.contains(
            "refused: the release build's statement is not about exactly the artefacts of its list"
        ),
        "{errors}"
    );
    carried(&exchange.join(ANSWER), &outbox.join(ANSWER));
    let outcome = lane_run(&root, (&commit, &build), &outbox, &keys);
    assert!(
        matches!(&outcome, Outcome::Refused(Refusal::Rejected(said))
            if said.contains("the signer refused: the release build's statement is not about exactly the artefacts of its list")),
        "{outcome:?}"
    );
    // The refusal stays the commit's answer, said by every run (detect and
    // warn): asked again, the same build is answered the same way. A later
    // commit's request replaces it; here a person clears it, and the same
    // commit, asked again, is signed: the signer's new answer takes the
    // place of its old one in the exchange.
    let again = lane_run(&root, (&commit, &build), &outbox, &keys);
    assert!(
        matches!(&again, Outcome::Refused(Refusal::Rejected(_))),
        "{again:?}"
    );
    fs::remove_dir_all(outbox.join(ANSWER)).expect("cleared by a person");
    assert!(matches!(
        lane_run(&root, (&commit, &build), &outbox, &keys),
        Outcome::Requested(_)
    ));
    carried(&outbox.join(REQUEST), &exchange.join(REQUEST));
    let (status, errors) = signed_in(&exchange, &credentials);
    assert_eq!(status, Some(0), "{errors}");
    carried(&exchange.join(ANSWER), &outbox.join(ANSWER));
    assert!(matches!(
        lane_run(&root, (&commit, &build), &outbox, &keys),
        Outcome::Signed(_)
    ));
}

/// A request in `exchange`, made by hand as the owner lays one:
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

/// Verifies: REQ-SIGN-204. Technique: partition -- what the signer comes
/// to: a signing, a refusal, no request. Oracle: sd-daemon(3), whose `<N>`
/// before a line on a unit's standard error journald stores as the entry's
/// PRIORITY: a signing a notice (5), a refusal or a failure an error (3)
/// (decision 0256; CONTRIBUTING §12d).
#[test]
fn each_line_of_the_signer_is_said_with_its_priority() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (credentials, _, _) = key(directory.path(), "release", 7);
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    let priority = |errors: &str| -> Vec<(String, String)> {
        errors
            .lines()
            .map(|line| {
                let (level, text) = line
                    .strip_prefix('<')
                    .and_then(|rest| rest.split_once('>'))
                    .unwrap_or_else(|| panic!("no priority before {line:?}"));
                (level.to_owned(), text.to_owned())
            })
            .collect()
    };
    handed(&exchange, NAMED, &entries(&[(PACKAGE, A)]));
    let (status, errors) = signed_in(&exchange, &credentials);
    assert_eq!(status, Some(0), "{errors}");
    assert_eq!(
        priority(&errors),
        [(
            "5".to_owned(),
            format!("[release-signer-signed] atomos-release-signer: signed the release of {NAMED}")
        )]
    );
    let build = handed(&exchange, NAMED, &entries(&[(PACKAGE, A)]));
    fs::write(build.join(SUMS), format!("{B}  {PACKAGE}\n")).expect("written");
    let (status, errors) = signed_in(&exchange, &credentials);
    assert_eq!(status, Some(1), "{errors}");
    let said = priority(&errors);
    assert_eq!(said.len(), 1, "{errors}");
    assert_eq!(said[0].0, "3");
    assert!(
        said[0]
            .1
            .starts_with("[release-signer-request-refused] atomos-release-signer: refused: "),
        "{errors}"
    );
    fs::remove_dir_all(exchange.join(ANSWER)).expect("removed");
    let (status, errors) = signed_in(&exchange, &credentials);
    assert_eq!(status, Some(2), "{errors}");
    assert_eq!(
        priority(&errors),
        [(
            "3".to_owned(),
            "[release-signer-nothing-asked] atomos-release-signer: no request to sign".to_owned()
        )]
    );
}

/// Verifies: REQ-SIGN-160. Technique: fault injection -- no program on
/// the signer's path but the two its run here is sandboxed by. Oracle: the
/// owner's ruling of 2026-12-27 (D-20261227-1526-10): the statement's
/// SHA-256 and every signature are made in the signer's own process, no
/// `openssl` and no `sha256sum` started.
#[test]
fn a_signer_that_can_start_no_program_signs_in_its_own_process() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (credentials, _, _) = key(directory.path(), "release", 7);
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(&exchange).expect("made");
    let build = handed(&exchange, NAMED, &entries(&[(PACKAGE, A)]));
    let statement_sum = sha256(&build.join(STATEMENT_FILE));
    let tools = directory.path().join("sandbox-alone");
    fs::create_dir_all(&tools).expect("made");
    let path = std::env::var_os("PATH").expect("a PATH");
    for program in ["unshare", "setpriv"] {
        let found = std::env::split_paths(&path)
            .map(|directory| directory.join(program))
            .find(|candidate| candidate.is_file())
            .expect("on the PATH");
        std::os::unix::fs::symlink(found, tools.join(program)).expect("linked");
    }
    let said = Run::new(tools.join("unshare"))
        .args([
            "--user",
            "--map-root-user",
            "setpriv",
            "--bounding-set=-all",
            "--inh-caps=-all",
            PROGRAM,
        ])
        .args([
            OsStr::new("sign"),
            exchange.as_os_str(),
            kept(&credentials).as_os_str(),
        ])
        .env("CREDENTIALS_DIRECTORY", &credentials)
        .env("PATH", &tools)
        .timeout(Timeout::Answer)
        .output()
        .expect("the program ran");
    let errors = String::from_utf8_lossy(&said.stderr);
    assert_eq!(said.status.code(), Some(0), "{errors}");
    let checks = fs::read_to_string(exchange.join(ANSWER).join(CHECKS)).expect("CHECKS.txt");
    assert!(
        checks.contains(&format!(", SHA-256 {statement_sum}\n")),
        "{checks}"
    );
}

/// Verifies: REQ-SIGN-217. Technique: state transition -- the signer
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
    // the request taken not yet removed; and a newer request the owner
    // laid beside it. And a state no stop of this signer leaves, as an
    // earlier one could: the request taken beside the answer of an earlier
    // request, of another commit, which the owner carried out and left --
    // never taken for this request's own.
    let taken = |exchange: &Path| {
        handed(exchange, NAMED, &listed);
        moved(
            Name::path(&exchange.join(REQUEST)),
            Name::path(&exchange.join(SIGNING)),
            Existing::Refused,
        )
        .expect("taken");
    };
    for stop in [
        "taken",
        "answer begun",
        "answered",
        "a newer request",
        "an earlier answer",
    ] {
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
            "an earlier answer" => {
                fs::create_dir(exchange.join(ANSWER)).expect("made");
                fs::write(exchange.join(ANSWER).join(COMMIT), format!("{OTHER}\n"))
                    .expect("written");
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
    // Nor is it said from a key the rule refuses: the file the owner keeps
    // open to others.
    let (status, output, errors) = signer(
        &[OsStr::new("public"), open.as_os_str()],
        Some(&credentials),
    );
    assert_eq!(status, Some(1));
    assert!(output.is_empty(), "nothing said on standard output");
    assert!(
        errors.contains("open.key is open to others than its owner (mode 0644)"),
        "{errors}"
    );
}

/// Verifies: REQ-SIGN-203. Technique: partition -- the key's file
/// another account's than root's. Oracle: the key's rule
/// (docs/releases.md, "The release key").
#[test]
fn the_program_signs_nothing_with_a_key_not_root_s() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (credentials, _, _) = key(directory.path(), "release", 7);
    let exchange = directory.path().join("exchange");
    fs::create_dir_all(exchange.join(REQUEST)).expect("made");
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
    // Nothing done: the request where it was, nothing taken.
    assert!(exchange.join(REQUEST).is_dir());
    assert!(!exchange.join(SIGNING).exists());
    assert!(!exchange.join(ANSWER).exists());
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
/// documented exit statuses: 4, no verdict, where the public half is not
/// read -- never 1, which tells the lane the answer is no signature.
#[test]
fn the_verifier_gives_no_verdict_on_a_public_half_that_is_not_there_or_no_pem() {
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
    assert_eq!(status, Some(4));
    assert!(errors.contains("no-key.pem could not be read"), "{errors}");
    let garbled = directory.path().join("garbled.pem");
    fs::write(&garbled, "no PEM\n").expect("written");
    let arguments = words(&garbled);
    let arguments: Vec<&OsStr> = arguments
        .iter()
        .map(std::ffi::OsString::as_os_str)
        .collect();
    let (status, _, errors) = signer(&arguments, None);
    assert_eq!(status, Some(4));
    assert!(
        errors.contains("is no public half of a composite key"),
        "{errors}"
    );
}

/// Verifies: REQ-SIGN-203, REQ-SIGN-204. Technique: inspection against the
/// specification. Oracle: decision 0115 as amended 2026-12-28.
#[test]
fn the_units_run_the_signer_with_its_key_alone_on_the_request_the_owner_brings() {
    // Specification of the signing computer as ci/jobs ships it (decision
    // 0115 as amended 2026-12-28; D-20261223-0652-2, D-20261227-1526-9; the
    // r30 addendum's LoadCredential= from a root-owned file): the signer's
    // unit runs this program on the exchange, its credential named as the
    // program reads it and no other, with no network and no capability; the
    // path unit starts it on the request the owner moves in, and on a
    // request taken and not answered, which the signer takes up again; the
    // exchange is the group's the owner is a member of; and no unit fetches
    // or returns anything.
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
    // copy is loaded from, and the one credential the unit loads.
    assert_eq!(
        values(&service, "LoadCredential="),
        [format!("{CREDENTIAL}:/etc/atomos/release-key")]
    );
    assert_eq!(values(&service, "PrivateNetwork="), ["yes"]);
    assert_eq!(values(&service, "IPAddressDeny="), ["any"]);
    assert_eq!(values(&service, "CapabilityBoundingSet="), [""]);
    assert_eq!(values(&service, "DynamicUser="), ["yes"]);
    assert_eq!(values(&service, "ReadWritePaths="), [exchange]);
    assert_eq!(values(&service, "SupplementaryGroups="), ["atomos-release"]);
    assert_eq!(
        values(&read("atomos-release-sign.path"), "PathExists="),
        [
            format!("{exchange}/{REQUEST}"),
            format!("{exchange}/{SIGNING}")
        ]
    );
    assert!(
        read("tmpfiles.d/atomos-release-sign.conf")
            .lines()
            .any(|line| line == format!("d {exchange} 2770 root atomos-release -"))
    );
    // The group alone, no account of the release's: the signer is a
    // dynamic user, and the owner's own account is the group's member.
    let accounts: Vec<String> = read("sysusers.d/atomos-release.conf")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(str::to_owned)
        .collect();
    assert_eq!(accounts, ["g atomos-release -"]);
    let mut units: Vec<String> = fs::read_dir(&jobs)
        .expect("read")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with("atomos-release"))
        .collect();
    units.sort();
    assert_eq!(
        units,
        ["atomos-release-sign.path", "atomos-release-sign.service"]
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
    // the signing computer runs. Blessed by ATOMOS_BLESS=1.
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
    atomos_testkit::golden::held(manifest.join("tests/golden/closure/closure.txt"), listed);
}
