// SPDX-License-Identifier: Apache-2.0

//! The release's signature through the deployed shape (decision 0115 §2 as
//! amended 2026-12-26; the review of block releasedeploy, finding 5): two
//! throwaway machines, the publishing builder and the signer's host, each
//! started from Debian 13's own cloud image as Debian publishes it -- its
//! digest pinned, fetched through the engine's verified download -- and
//! each given exactly what its role's rows of `ci/tools.tsv` give a host of
//! that role ([`kit`]): the accounts, the directories, the SSH server's
//! part, the units and the programs, laid where a setup installs them, and
//! the files placed by hand, each a throwaway of the test's own -- the
//! release key's seed among them, never the project's.
//!
//! Nothing of cloud-init: what the test hands each machine is systemd's
//! credentials alone -- the units that set it up and ask each claim, one
//! after another -- and a disk of what an administrator brings. The two
//! stand on one wire of their own, and nothing of either leaves the host.
//!
//! The lane asks on the builder, as `cargo xtask release request` asks:
//! its request, written by the lane itself ([`lane::request`]) on a
//! repository of the test's own, is moved into the builder's outbox whole
//! by the lane's account. The signer's host fetches it over SFTP as the
//! transport's unit does, its path unit starts the signer as its unit
//! runs it -- a dynamic user, the key loaded by `LoadCredential=` -- and
//! the return brings the answer back into the outbox, where the lane's
//! account checks it with the signer's `verify` against the key's public
//! half, as the lane takes an answer. The answer's files are brought out
//! over the builder's serial line, and the signatures verified here again
//! under each file's namespace.

#![cfg(all(feature = "qemu", feature = "network"))]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use atomos_ci::model::Role;
use atomos_ci::process::Program;
use atomos_ci::release::held::FEATURES;
use atomos_ci::release::lane::{self, Asked, Outcome, PUBLIC_KEY, VERIFIER};
use atomos_ci::tools::{self, Job, Kind, Tool};
use atomos_cryptography::signature::{Namespace, PublicKey, SigningKey};
use atomos_qemu::machine::{self, BLOCK, Bus, Credential, Disk, Format, Network, Written};
use atomos_release_record::checks::CHECKS;
use atomos_release_record::exchange::{self, ANSWER, REQUEST, REQUESTED, TAKEN};
use atomos_release_record::provenance::{Made, STATEMENT_FILE, Statement};
use atomos_release_record::sums::{Digest, Entry, SUMS};
use atomos_secret::Key;
use atomos_testkit::qemu::{Firmware, Machine, card, described, enclosing, plain, workspace};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The repository's list of tools, whose role rows the pair is laid from
/// (`atomos_ci::tools::LIST`).
const LIST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/tools.tsv");

/// The repository's jobs, the files the role rows name
/// (`atomos_ci::tools::JOBS`).
const JOBS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/jobs");

/// The signer's program as cargo built it for these tests: the lane's
/// verifier, which its first run, the request, never starts.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-release-signer");

/// Debian 13's cloud image for a generic cloud of 2026-12-17 (serial
/// 2695): its SHA-512 the one Debian's `SHA512SUMS` beside it gives,
/// `95353a3b...269867a2e42`, and its SHA-256 and size as measured of the
/// file that matched it (2026-12-27). It carries OpenSSH's server and
/// client and systemd 257.
const DEBIAN: (&str, &str, u64) = (
    "https://cloud.debian.org/images/cloud/trixie/20261217-2695/\
     debian-13-genericcloud-amd64-20261217-2695.qcow2",
    "439392024a2d372cd83d32f115196f3eec70436ae98a5d3adbf3f9232b1b4369",
    341_835_776,
);

/// The builder's address on the wire, and the signer's host's.
const ADDRESSES: [&str; 2] = ["192.168.53.1", "192.168.53.2"];

/// The builder's cards' hardware address, and the signer's host's.
const CARDS: [&str; 2] = ["52:54:00:53:00:01", "52:54:00:53:00:02"];

/// The name the signer's host knows the builder by, in its own hosts file:
/// a name of the domain RFC 6761 keeps for tests.
const BUILDER: &str = "release-builder.test";

/// The transport's account, on both hosts (`ci/jobs/sysusers.d/`).
const TRANSPORT: &str = "atomos-release-transport";

/// The group that shares the outbox and the exchange.
const GROUP: &str = "atomos-release";

/// The release lane's account on the builder, which the owner makes and
/// puts in [`GROUP`] by hand (docs/releases.md, "Setting up the release
/// hosts").
const LANE: &str = "atomos-release-lane";

/// The builder's outbox (`ci/jobs/tmpfiles.d/atomos-release-outbox.conf`).
const OUTBOX: &str = "/var/lib/atomos-release-transport/outbox";

/// Where the release build the lane asks about lies on the builder, and the
/// repository's keys directory with the release key's public half.
const RELEASED: (&str, &str) = ("/srv/release/build", "/srv/release/keys");

/// The tier verdict's public key the signer's unit is to load
/// (`LoadCredential=atomos-release-verdict-key:`, Q-410): placed already,
/// so that the test holds once the unit loads it.
const VERDICT_KEY: &str = "/etc/atomos/release-verdict-key.pem";

/// Where each machine finds what the test hands it.
const PAYLOAD: &str = "/run/payload";

/// What each unit of the test's says as it ends, before its name.
const ENDED: &str = "ATOMOS-PAIR ";

/// The release VM's host and the stage-3 run its build names: what the
/// signer signs only for.
const RELEASE_VM: (&str, &str) = ("atomos-build4", "stage3-run-1");

/// The tests' repository's lock list, and its SHA-256 as `sha256sum` says
/// it: what the release's statement must name.
const LOCK: (&str, &str) = (
    "# the lock list of the tests' repository\nversion = 4\n",
    "095b65218926cf8aaad877d1048146b809a2b9b245f656ec4a03bdbef6385f59",
);

/// What the remote command of a login that should never run says, made
/// of two words so that no line that names it says it whole.
const REACHED: (&str, &str) = ("ATOMOS-PAIR-SHELL", "REACHED");

/// The units of the deployed shape on the signer's host that run a step of
/// the request's way.
const SIGNER_HOST_UNITS: [&str; 3] = [
    "atomos-release-fetch.service",
    "atomos-release-sign.service",
    "atomos-release-return.service",
];

/// The lowest and the highest user ID systemd gives a dynamic user
/// (systemd.exec(5), `DynamicUser=`).
const DYNAMIC: std::ops::RangeInclusive<u32> = 61_184..=65_519;

/// Verifies: REQ-SIGN-204, REQ-SIGN-203, REQ-SIGN-205, REQ-SIGN-206.
/// Technique: state transition, end to end. Oracle:
/// the composite's verification here of the signatures the builder's serial
/// line gave, under each file's namespace, and the units' own ends.
#[test]
fn a_release_request_is_signed_through_the_deployed_builder_and_signer_s_host() {
    let at = workspace();
    let image = downloaded();
    let seed = seeded();
    let signing = SigningKey::from_seed(&Key::new(Box::new(seed))).expect("a throwaway key");
    let (builder_described, signer_described, commit, build) =
        pair_described(&at, &image, (seed, &signing));
    let firmware = Firmware::sold(&at);
    let (builder_at, signer_at) = (at.join("builder"), at.join("signer"));

    let builder = Machine::start(&firmware, &builder_at, &builder_described);
    let ready = plain(&builder.until(&[&format!("{ENDED}ready ")], Timeout::Boot.duration()));
    for unit in ["setup", "lane-account", "asked"] {
        assert_eq!(
            ended(&ready, unit),
            "success 0",
            "the builder's {unit}:\n{}",
            tail(&ready)
        );
    }
    let signer = Machine::start(&firmware, &signer_at, &signer_described);
    let done = plain(&signer.until(&[&format!("{ENDED}done ")], Timeout::Scenario.duration()));
    assert_eq!(
        ended(&done, "setup"),
        "success 0",
        "the signer's host's setup:\n{}",
        tail(&done)
    );
    // The transport's account reads neither key: the release key's seed is
    // root's alone, and the transport's own SSH key is loaded for its units
    // alone, never read by the account itself.
    for unit in ["unread-release-key", "unread-transport-key"] {
        assert_eq!(
            ended(&done, unit),
            "exit-code 1",
            "{unit}:\n{}",
            tail(&done)
        );
    }
    assert_eq!(
        ended(&done, "fetch"),
        "success 0",
        "the fetch:\n{}",
        tail(&done)
    );

    // The answer on the builder -- or a unit of the deployed shape on the
    // signer's host failed, after which none comes.
    let answered_marker = format!("{ENDED}answered ");
    let answered = plain(&builder.waiting_for(
        "the answer in the outbox, or a failed unit of the signer's host",
        Timeout::Scenario.duration(),
        |said| {
            plain(said).contains(&answered_marker)
                || SIGNER_HOST_UNITS.iter().any(|unit| {
                    plain(&signer.said()).contains(&format!("{unit}: Failed with result"))
                })
        },
    ));
    assert!(
        answered.contains(&answered_marker),
        "no answer reached the builder; the signer's host said:\n{}",
        tail(&plain(&signer.said()))
    );
    let journal_said =
        plain(&signer.until(&[&format!("{ENDED}signed ")], Timeout::Start.duration()));
    let said_by_signer = plain(&signer.said());

    // The builder's sshd held the transport's account to SFTP: a command
    // asked of it never ran, and every login was by the one key.
    assert!(
        !said_by_signer.contains(&[REACHED.0, REACHED.1].concat()),
        "the transport's account ran a command on the builder:\n{}",
        tail(&said_by_signer)
    );
    assert!(
        answered.contains(&format!(
            "Accepted publickey for {TRANSPORT} from {}",
            ADDRESSES[1]
        )),
        "the builder's sshd never let the transport's account in by its key:\n{}",
        tail(&answered)
    );

    answer_held(&answered, &build, &signing);

    // The signer ran as a dynamic user of the exchange's group: what it
    // said, it said as no account of the machine's.
    let uid = signer_uid(&journal_said, &commit);
    assert!(
        DYNAMIC.contains(&uid),
        "the signer ran as {uid}, no dynamic user"
    );

    // Every package each role's rows name is on its host.
    assert_eq!(
        ended(&ready, "builder-packages"),
        "success 0",
        "the builder's packages:\n{}",
        tail(&ready)
    );
    assert_eq!(
        ended(&done, "packages"),
        "success 0",
        "the role's packages:\n{}",
        tail(&done)
    );
}

/// The pair laid in `at` and described: Debian's `image` beneath each
/// machine, the release key made from `seed` (`signing`), the lane's
/// request asked, each role's kit and placed files in its machine's
/// payload, and the units that set each up and ask its claims. The two
/// machines, the commit asked, and the release build's directory.
fn pair_described(
    at: &atomos_testkit::qemu::Workspace,
    image: &Path,
    (seed, signing): ([u8; 32], &SigningKey),
) -> (machine::Machine, machine::Machine, String, PathBuf) {
    let (builder_at, signer_at) = (at.directory("builder"), at.directory("signer"));
    let keys = Keys::made(&at.join("keys"));

    // The lane's request, on a repository of the test's own.
    let builder_payload = builder_at.join("payload");
    let (commit, build) = requested(&at.join("lane"), &builder_payload, signing);
    let builder_kit = kit(Role::ReleaseBuild, &builder_payload.join("kit"));
    let signer_payload = signer_at.join("payload");
    let signer_kit = kit(Role::ReleaseSign, &signer_payload.join("kit"));
    let (builder_files, signer_files) = (builder_placed(&keys), signer_placed(&keys, seed));
    placed(&builder_kit, &builder_payload, &builder_files);
    placed(&signer_kit, &signer_payload, &signer_files);
    for (payload, index) in [(&builder_payload, 0), (&signer_payload, 1)] {
        written(&payload.join("wire.network"), &wire_network(index));
    }
    written(
        &builder_payload.join("host-key"),
        &std::fs::read_to_string(keys.host.0.as_path()).expect("the host key"),
    );
    written(
        &builder_payload.join("host-key.pub"),
        &std::fs::read_to_string(keys.host.1.as_path()).expect("the host key's public half"),
    );
    written(
        &signer_payload.join("hosts"),
        &format!("127.0.0.1\tlocalhost\n{}\t{BUILDER}\n", ADDRESSES[0]),
    );

    let wire = builder_at.join("wire.sock");
    let builder_described = machine::Machine {
        directory: builder_at.clone(),
        ..pair_member(
            &builder_at,
            image,
            &builder_payload,
            card(
                CARDS[0],
                None,
                Network::Stream {
                    socket: wire.clone(),
                    listens: true,
                },
            ),
            builder_units(&builder_at, (&builder_kit, &builder_files), &commit),
        )
    };
    let signer_described = machine::Machine {
        // On the builder's wire: started in the test's workspace, which
        // holds both machines' directories.
        directory: enclosing(&[&builder_at, &signer_at]),
        ..pair_member(
            &signer_at,
            image,
            &signer_payload,
            card(
                CARDS[1],
                None,
                Network::Stream {
                    socket: wire,
                    listens: false,
                },
            ),
            signer_units(&signer_at, (&signer_kit, &signer_files)),
        )
    };

    (builder_described, signer_described, commit, build)
}

/// What the builder's outbox held once the answer was there, and the
/// answer's files as its serial line said them, held to what was asked:
/// every file of an answer, the outbox's group's; nothing the builder
/// handed left; the list the one of `build`; and each signature verified
/// with `signing`'s public half under its file's namespace and under no
/// other.
fn answer_held(answered: &str, build: &Path, signing: &SigningKey) {
    // The lane's check, as the lane's account: the answer is the one
    // written from the build asked, each signature verified with the key's
    // public half.
    assert_eq!(
        ended(answered, "verified"),
        "success 0",
        "the lane's verify:\n{}",
        tail(answered)
    );
    let listed = outbox_listing(answered);
    let mut names: Vec<&str> = listed
        .keys()
        .filter_map(|path| path.strip_prefix("answer/"))
        .collect();
    names.sort_unstable();
    let published = format!("provenance.{}.json", RELEASE_VM.0);
    assert_eq!(
        names,
        [
            "CHECKS.txt",
            "CHECKS.txt.sig",
            "SHA256SUMS",
            "SHA256SUMS.sig",
            "commit",
            published.as_str()
        ],
        "{listed:?}"
    );
    for (path, owner) in &listed {
        if path.starts_with("answer/") {
            assert_eq!(
                owner.1, GROUP,
                "{path} is not the outbox's group's: {listed:?}"
            );
        }
    }
    // What the builder handed is gone: the request taken, the taken one
    // removed by the return.
    for gone in [REQUEST, TAKEN] {
        assert!(
            !listed.contains_key(gone),
            "{gone} is still in the outbox: {listed:?}"
        );
    }

    // The signatures again, here: the list the lane asked for, signed under
    // the list's namespace and not under CHECKS.txt's, and the other way
    // round.
    let sums = exported(answered, SUMS);
    assert_eq!(
        sums,
        std::fs::read(build.join(SUMS)).expect("the build's list")
    );
    let public: PublicKey = signing.public();
    for (name, own, other) in [
        (SUMS, Namespace::ReleaseSums, Namespace::ReleaseChecks),
        (CHECKS, Namespace::ReleaseChecks, Namespace::ReleaseSums),
    ] {
        let bytes = exported(answered, name);
        let signature = exported(answered, &exchange::signature(name));
        assert!(public.verify(own, &bytes, &signature), "{name}");
        assert!(
            !public.verify(other, &bytes, &signature),
            "{name} under another namespace"
        );
    }
}

/// The throwaway keys of the transport and of the builder's host.
struct Keys {
    /// The transport's SSH key and its public half.
    transport: (PathBuf, PathBuf),
    /// The builder's host key and its public half.
    host: (PathBuf, PathBuf),
}

impl Keys {
    /// Both made by `ssh-keygen` in `directory`, with no passphrase.
    fn made(directory: &Path) -> Self {
        std::fs::create_dir_all(directory).expect("the keys' directory");
        let made = |name: &str| {
            let file = directory.join(name);
            let ran = Run::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
                .args([&file])
                .timeout(Timeout::Start)
                .stderr_to_stdout()
                .output()
                .unwrap_or_else(|error| panic!("ssh-keygen: {}", atomos_error::said(&error)));
            assert!(
                ran.status.success(),
                "ssh-keygen: {}",
                String::from_utf8_lossy(&ran.stdout)
            );
            (file.clone(), file.with_extension("pub"))
        };
        Self {
            transport: made("transport"),
            host: made("host"),
        }
    }
}

/// A seed of 32 bytes drawn from the kernel's random source: the release
/// key's for this test alone.
fn seeded() -> [u8; 32] {
    let mut seed = [0; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut seed))
        .expect("the kernel's random source");
    seed
}

/// `text` written to `path`, its directory made.
fn written(path: &Path, text: &str) {
    written_bytes(path, text.as_bytes());
}

/// `bytes` written to `path`, its directory made.
fn written_bytes(path: &Path, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().expect("a directory")).expect("its directory");
    std::fs::write(path, bytes).unwrap_or_else(|why| panic!("{}: {why}", path.display()));
}

/// Debian's image, from the downloads the acceptance tests share, fetched
/// there where it is not -- by the engine's own scheduler, held to its size
/// and its SHA-256 on the way.
fn downloaded() -> PathBuf {
    let (source, sha256, size) = DEBIAN;
    let into = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("acceptance-downloads/debian")
        .join(sha256);
    std::fs::create_dir_all(into.parent().expect("a directory")).expect("the downloads");
    atomos_oci::fetch::Fetcher::default()
        .have(&atomos_oci::fetch::Wanted {
            sources: vec![source.to_owned()],
            sha256: sha256.to_owned(),
            size,
            into: into.clone(),
            need: 0,
        })
        .unwrap_or_else(|error| panic!("Debian's image: {}", atomos_error::said(&error)));
    into
}

/// A program run in `directory` to its end, which must succeed, with the
/// tests' fixed author and dates: what it said.
fn ran_in(directory: &Path, program: &str, arguments: &[&str]) -> String {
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

/// The lane's request, made in `at`: a repository of one commit whose
/// release set is rooted, the release VM's
/// build of it, and the lane's run on it, which writes its request into the
/// outbox in `payload` and lays the build and the key's public half there
/// as the builder holds them. The commit, and the build's directory.
fn requested(at: &Path, payload: &Path, signing: &SigningKey) -> (String, PathBuf) {
    let root = at.join("repository");
    std::fs::create_dir_all(&root).expect("the repository");
    ran_in(&root, "git", &["init", "--quiet", "--initial-branch=main"]);
    written(
        &root.join("Cargo.toml"),
        "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"0.1.0\"\n",
    );
    written(&root.join("Cargo.lock"), LOCK.0);
    written(
        &root.join(FEATURES),
        "inputs\tabc\nworkspace\tserde 1.0.0\tstd\nrelease\tserde 1.0.0\tstd\n",
    );
    ran_in(&root, "git", &["add", "--all"]);
    ran_in(
        &root,
        "git",
        &["commit", "--quiet", "--message", "the commit"],
    );
    let commit = ran_in(&root, "git", &["rev-parse", "HEAD"]);

    let listed = vec![
        Entry {
            name: "atomos_0.1.0~nightly.20261222-1_amd64.deb".to_owned(),
            digest: Digest::of_text(&"1".repeat(64)).expect("a digest"),
        },
        Entry {
            name: "atomos-0.1.0-nightly.20261222.cdx.json".to_owned(),
            digest: Digest::of_text(&"2".repeat(64)).expect("a digest"),
        },
    ];
    let build = payload.join("build");
    let list: String = {
        let mut sorted = listed.clone();
        sorted.sort();
        sorted.iter().fold(String::new(), |mut list, entry| {
            let _ = writeln!(list, "{}  {}", entry.digest.as_str(), entry.name);
            list
        })
    };
    written(&build.join(SUMS), &list);
    let mut sorted = listed;
    sorted.sort();
    let statement = Statement::of(
        &Made {
            commit: commit.clone(),
            version: "0.1.0-nightly.20261222".to_owned(),
            epoch: 1_766_397_600,
            lock: Digest::of_text(LOCK.1).expect("a digest"),
            toolchain: vec!["rustc 1.99.0".to_owned()],
            environment: "reference".to_owned(),
            surroundings: Vec::new(),
            tested_by: Some(RELEASE_VM.1.to_owned()),
            host: RELEASE_VM.0.to_owned(),
            invocation: "deployed".to_owned(),
            times: (1, 2),
        },
        &sorted,
    );
    written(&build.join(STATEMENT_FILE), &statement.written());
    let keys = payload.join("keys");
    written(
        &keys.join(PUBLIC_KEY),
        &signing.public().to_pem().expect("its PEM"),
    );
    let outbox = payload.join("outbox");
    std::fs::create_dir_all(&outbox).expect("the lane's outbox");
    let outcome = lane::request(&Asked {
        root: &root,
        keys: &keys,
        revision: &commit,
        build: &build,
        outbox: &outbox,
        verifier: Program::new(PROGRAM),
        now: SystemTime::now(),
    })
    .expect("the lane ran");
    assert!(
        matches!(outcome, Outcome::Requested),
        "the lane did not ask: {outcome:?}"
    );
    (commit, build)
}

/// What a host of a role is given, as a setup gives it: every file laid,
/// by its path from the machine's root and its mode, and the role's rows.
struct Kit {
    /// The files, by their paths from the machine's root, and their modes.
    files: Vec<(PathBuf, &'static str)>,
    /// The role's rows of `ci/tools.tsv`.
    rows: Vec<Tool>,
}

/// What a host of `role` is given, laid into `into` in the layout it is
/// installed in -- `usr/local/libexec/atomos/` the role's programs,
/// `etc/...` its jobs, where [`Job::of`] installs them -- from the role's
/// rows of `ci/tools.tsv`, read by the CI's own reader: what `cargo xtask
/// setup --for <role>` installs, and the one place this test takes it from.
/// The programs are built as that setup builds them, release builds from
/// the lock ([`built`]).
fn kit(role: Role, into: &Path) -> Kit {
    // The paths named here are the CI's own, so that neither drifts.
    assert!(LIST.ends_with(&format!("/{}", tools::LIST)));
    assert!(JOBS.ends_with(&format!("/{}", tools::JOBS)));
    let rows: Vec<Tool> = tools::read_file(Path::new(LIST))
        .unwrap_or_else(|error| panic!("{LIST}: {}", atomos_error::said(&error)))
        .into_iter()
        .filter(|tool| tool.roles.contains(&role))
        .collect();
    let programs = built(
        &rows
            .iter()
            .filter(|tool| tool.kind == Kind::Own)
            .map(|tool| tool.name.as_str())
            .collect::<Vec<_>>(),
    );
    let mut files = Vec::new();
    for tool in &rows {
        let (from, installed, mode) = match tool.kind {
            Kind::Own => (
                programs.join(&tool.name),
                Path::new(tools::LIBEXEC).join(&tool.name),
                "0755",
            ),
            Kind::Job => {
                let (_, installed) =
                    Job::of(&tool.name).unwrap_or_else(|| panic!("{} names no job", tool.name));
                (Path::new(JOBS).join(&tool.name), installed, "0644")
            }
            _ => continue,
        };
        assert!(from.is_file(), "{} is not there", from.display());
        let laid = into.join(&installed);
        std::fs::create_dir_all(laid.parent().expect("a directory")).expect("the kit");
        std::fs::copy(&from, &laid)
            .unwrap_or_else(|why| panic!("{}, into the kit: {why}", from.display()));
        files.push((installed, mode));
    }
    Kit { files, rows }
}

/// The workspace's programs `names`, built as a setup builds a role's
/// programs -- release, from the lock, nothing fetched -- into a target
/// directory of the tests' own, so that the pair needs nothing built before
/// it and takes no program another run left in `target/release`: the
/// directory they are in. Built once for both roles, the second build
/// finds them made.
fn built(names: &[&str]) -> PathBuf {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("deployed-programs");
    let mut arguments = vec![
        "build",
        "--release",
        "--locked",
        "--offline",
        "--target-dir",
        target
            .to_str()
            .expect("the target directory's path is text"),
    ];
    for name in names {
        arguments.extend(["-p", name]);
    }
    let said = Run::new(env!("CARGO"))
        .args(&arguments)
        .timeout(Timeout::Build)
        .output()
        .expect("cargo ran");
    assert!(
        said.status.success(),
        "cargo {} failed:\n{}",
        arguments.join(" "),
        String::from_utf8_lossy(&said.stderr)
    );
    target.join("release")
}

/// Files placed by hand on a host, by their absolute paths, each with its
/// content and its mode.
type Placed = BTreeMap<&'static str, (Vec<u8>, &'static str)>;

/// The files placed by hand, by their paths, each with its content and
/// mode, written into `payload`'s `placed/`: every one the kit's rows name
/// placed, as a host of its role must have it before it runs.
fn placed(kit: &Kit, payload: &Path, files: &Placed) {
    for tool in kit.rows.iter().filter(|tool| tool.kind == Kind::Placed) {
        assert!(
            files.contains_key(tool.name.as_str()),
            "{} is placed on a host of its role, and the test places nothing there",
            tool.name
        );
    }
    for (path, (content, _)) in files {
        written_bytes(
            &payload.join("placed").join(path.trim_start_matches('/')),
            content,
        );
    }
}

/// What the owner places on the builder: the transport's public key, the
/// one key its account is let in by.
fn builder_placed(keys: &Keys) -> Placed {
    BTreeMap::from([(
        "/etc/atomos/release-transport.keys",
        (
            std::fs::read(&keys.transport.1).expect("the transport's public key"),
            "0644",
        ),
    )])
}

/// What the owner places on the signer's host: the release key's seed and
/// the transport's SSH key, root's alone; the builder and its host key; and
/// the tier verdict's public key.
fn signer_placed(keys: &Keys, seed: [u8; 32]) -> Placed {
    let host_key = std::fs::read_to_string(&keys.host.1).expect("the host key's public half");
    let verdict = SigningKey::from_seed(&Key::new(Box::new(seeded())))
        .expect("a throwaway verdict key")
        .public()
        .to_pem()
        .expect("its PEM");
    BTreeMap::from([
        ("/etc/atomos/release-key", (seed.to_vec(), "0600")),
        (
            "/etc/atomos/release-transport-key",
            (
                std::fs::read(&keys.transport.0).expect("the transport's key"),
                "0600",
            ),
        ),
        (
            "/etc/atomos/release-builder",
            (
                format!("ATOMOS_RELEASE_BUILDER={TRANSPORT}@{BUILDER}\n").into_bytes(),
                "0644",
            ),
        ),
        (
            "/etc/atomos/release-known-hosts",
            (
                format!("{BUILDER} {}\n", host_key.trim_end()).into_bytes(),
                "0644",
            ),
        ),
        (VERDICT_KEY, (verdict.into_bytes(), "0644")),
    ])
}

/// The network of the wire for the pair's machine `index` -- the builder's
/// first, the signer's host's second -- bound to its card by its hardware
/// address, its address set whether or not the other end is there yet.
fn wire_network(index: usize) -> String {
    format!(
        "[Match]\nMACAddress={}\n\n[Network]\nAddress={}/24\nConfigureWithoutCarrier=yes\n\
         LinkLocalAddressing=no\nIPv6AcceptRA=no\n",
        CARDS[index], ADDRESSES[index]
    )
}

/// What each machine's journal says, said on its console too, where the
/// test reads it: every unit's of the deployed shape and sshd's among it.
const JOURNAL_ON_CONSOLE: &str = "[Journal]\nForwardToConsole=yes\nMaxLevelConsole=info\n";

/// A machine of the pair, in `at`: two processors, its system Debian's
/// image beneath an overlay that is thrown away, `payload` as a disk of
/// what the test hands it, one card on the pair's wire, and `credentials`.
fn pair_member(
    at: &Path,
    image: &Path,
    payload: &Path,
    plugged: machine::Card,
    credentials: Vec<Credential>,
) -> machine::Machine {
    written(&payload.join("journald.conf"), JOURNAL_ON_CONSOLE);
    machine::Machine {
        processors: std::num::NonZeroU32::new(2).expect("two"),
        memory: machine::mebibytes(1536),
        disks: vec![
            attached(image, Format::Qcow2, None),
            attached(payload, Format::Directory, Some("ATOMOS-PAYLOAD")),
        ],
        cards: vec![plugged],
        credentials,
        ..described(at)
    }
}

/// A disk of a machine of the pair: `file`, in `format`, on virtio,
/// answering with `serial` where it is given one -- and the one started
/// from where not -- its writes thrown away.
fn attached(file: &Path, format: Format, serial: Option<&str>) -> Disk {
    Disk {
        file: file.to_owned(),
        format,
        bus: Bus::Virtio,
        slot: None,
        serial: serial.map(atomos_testkit::qemu::serial_number),
        written: Written::Discarded,
        boot_order: serial.is_none().then_some(0),
        block: BLOCK,
    }
}

/// The text of the test's unit `name`, after `after` where it follows
/// another: a oneshot whose output goes to the console, saying as it ends
/// how it ended. The first of a machine's units waits for cloud-init where
/// the image starts it, so that nothing of it runs after the test's setup.
fn unit_text(name: &str, after: Option<&str>, service: &str) -> String {
    let after = after.map_or_else(
        || "After=cloud-final.service\n".to_owned(),
        |unit| format!("Wants={unit}\nAfter={unit}\n"),
    );
    format!(
        "[Unit]\nDescription=The deployed pair: {name}\n{after}\n[Service]\nType=oneshot\n\
         TimeoutStartSec=5min\nStandardOutput=journal+console\nStandardError=inherit\n\
         {service}ExecStopPost=/usr/bin/echo \"{ENDED}{name} ${{SERVICE_RESULT}} ${{EXIT_STATUS}}\"\n"
    )
}

/// The credential `name` of systemd's, `value`, in a file of `at` named for
/// it: how a unit's text, newlines and all, reaches the machine.
fn credential_in(at: &Path, name: &str, value: &str) -> Credential {
    Credential::kept(&at.join(format!("{name}.credential")), name, value)
        .unwrap_or_else(|why| panic!("{name}: {why}"))
}

/// The units `services` handed as credentials in `at`, one after another,
/// each after the one before whatever became of it: the last one's name.
fn chained(at: &Path, services: Vec<(&str, String)>, handed_units: &mut Vec<Credential>) -> String {
    let mut before: Option<String> = None;
    for (name, service) in services {
        let unit = format!("atomos-pair-{name}.service");
        handed_units.push(credential_in(
            at,
            &format!("systemd.extra-unit.{unit}"),
            &unit_text(name, before.as_deref(), &service),
        ));
        before = Some(unit);
    }
    before.expect("a unit at least")
}

/// Each line of `commands` a unit's `ExecStart=`.
fn started(commands: &[String]) -> String {
    commands.iter().fold(String::new(), |mut lines, command| {
        let _ = writeln!(lines, "ExecStart={command}");
        lines
    })
}

/// What root does first on a machine of the pair: the payload mounted --
/// `readable` by root alone where it holds secrets -- the console told the
/// journal, and the wire's network up.
fn mounted_and_wired(readable: &str) -> Vec<String> {
    vec![
        "/usr/bin/udevadm wait --timeout=120 /dev/disk/by-id/virtio-ATOMOS-PAYLOAD-part1"
            .to_owned(),
        format!("/usr/bin/mkdir -p {PAYLOAD}"),
        format!(
            "/usr/bin/mount -o ro,{readable} /dev/disk/by-id/virtio-ATOMOS-PAYLOAD-part1 {PAYLOAD}"
        ),
        format!(
            "/usr/bin/install -D -m 0644 {PAYLOAD}/journald.conf \
             /run/systemd/journald.conf.d/50-console.conf"
        ),
        "/usr/bin/systemctl restart systemd-journald.service".to_owned(),
        format!(
            "/usr/bin/install -D -m 0644 {PAYLOAD}/wire.network /run/systemd/network/05-atomos-pair-wire.network"
        ),
        "/usr/bin/systemctl start systemd-networkd.service".to_owned(),
        "/usr/bin/networkctl reload".to_owned(),
    ]
}

/// What a setup does with the kit on its host: every file installed as
/// root with its mode, the placed files first; then, as `cargo xtask setup`
/// does once a job is installed (`atomos_ci::tools`), the accounts made,
/// the directories, systemd told, the SSH server's configuration checked
/// and the server reloaded, and every `.path` and `.timer` enabled and
/// started.
fn installed(kit: &Kit, placed: &Placed) -> Vec<String> {
    let mut commands: Vec<String> = placed
        .iter()
        .map(|(path, (_, mode))| {
            format!("/usr/bin/install -D -m {mode} -o root -g root {PAYLOAD}/placed{path} {path}")
        })
        .collect();
    commands.extend(kit.files.iter().map(|(path, mode)| {
        format!(
            "/usr/bin/install -D -m {mode} -o root -g root {PAYLOAD}/kit/{} /{}",
            path.display(),
            path.display()
        )
    }));
    let jobs: Vec<(Job, PathBuf, &str)> = kit
        .rows
        .iter()
        .filter(|tool| tool.kind == Kind::Job)
        .filter_map(|tool| Job::of(&tool.name).map(|(job, path)| (job, path, tool.name.as_str())))
        .collect();
    let of = |wanted: Job| jobs.iter().filter(move |(job, _, _)| *job == wanted);
    if of(Job::Accounts).next().is_some() {
        commands.push("/usr/bin/systemd-sysusers".to_owned());
    }
    let directories: Vec<String> = of(Job::Directories)
        .map(|(_, path, _)| format!("/{}", path.display()))
        .collect();
    if !directories.is_empty() {
        commands.push(format!(
            "/usr/bin/systemd-tmpfiles --create {}",
            directories.join(" ")
        ));
    }
    if of(Job::Service).chain(of(Job::Trigger)).next().is_some() {
        commands.push("/usr/bin/systemctl daemon-reload".to_owned());
    }
    if of(Job::Ssh).next().is_some() {
        commands.push("/usr/sbin/sshd -t".to_owned());
        commands.push("/usr/bin/systemctl reload ssh.service".to_owned());
    }
    let triggers: Vec<&str> = of(Job::Trigger).map(|(_, _, name)| *name).collect();
    if !triggers.is_empty() {
        commands.push(format!(
            "/usr/bin/systemctl enable --now {}",
            triggers.join(" ")
        ));
    }
    commands
}

/// The packages the role's rows name, each asked of Debian's package
/// database: a unit that ends 0 where every one is installed.
fn packages(kit: &Kit) -> String {
    let names: Vec<&str> = kit
        .rows
        .iter()
        .filter(|tool| tool.kind == Kind::Package)
        .map(|tool| tool.name.as_str())
        .collect();
    started(&[format!("/usr/bin/dpkg-query --show {}", names.join(" "))])
}

/// The builder's units, handed as credentials in `at`: its setup -- its
/// host key, the kit and the transport's public key placed --, the lane's
/// account, the release build, the lane's request moved into the outbox
/// whole, and the watch for an answer; and, once one is there, the lane's
/// check of it, what the outbox holds, and the answer's files said on the
/// console.
fn builder_units(at: &Path, (kit, files): (&Kit, &Placed), commit: &str) -> Vec<Credential> {
    let mut setup = mounted_and_wired("uid=0,gid=0");
    setup.extend([
        format!("/usr/bin/install -D -m 0600 {PAYLOAD}/host-key /etc/ssh/ssh_host_ed25519_key"),
        format!(
            "/usr/bin/install -D -m 0644 {PAYLOAD}/host-key.pub /etc/ssh/ssh_host_ed25519_key.pub"
        ),
        "/usr/bin/systemctl restart ssh.service".to_owned(),
    ]);
    setup.extend(installed(kit, files));
    let (build, release_keys) = RELEASED;
    let mut released: Vec<String> = [SUMS, STATEMENT_FILE]
        .iter()
        .map(|name| format!("/usr/bin/install -D -m 0644 {PAYLOAD}/build/{name} {build}/{name}"))
        .collect();
    released.push(format!(
        "/usr/bin/install -D -m 0644 {PAYLOAD}/keys/{PUBLIC_KEY} {release_keys}/{PUBLIC_KEY}"
    ));
    // The lane's request, moved into the outbox whole by the lane's
    // account, with the modes the lane gives it (`lane::request`).
    let part = format!("{OUTBOX}/{}", exchange::part(REQUEST));
    let mut asked = vec![format!(
        "/usr/bin/install -d -m 2770 {part} {part}/{}",
        exchange::BUILD
    )];
    asked.extend(REQUESTED.iter().map(|name| {
        format!("/usr/bin/install -m 0660 {PAYLOAD}/outbox/{REQUEST}/{name} {part}/{name}")
    }));
    asked.push(format!(
        "/usr/bin/mv --no-target-directory {part} {OUTBOX}/{REQUEST}"
    ));
    let lane_account = format!("User={LANE}\nUMask=0007\n");
    let mut units = Vec::new();
    chained(
        at,
        vec![
            ("setup", started(&setup)),
            (
                "lane-account",
                started(&[format!(
                    "/usr/sbin/useradd --system --no-create-home --home-dir /nonexistent \
                     --shell /usr/sbin/nologin --groups {GROUP} {LANE}"
                )]),
            ),
            ("released", started(&released)),
            ("asked", format!("{lane_account}{}", started(&asked))),
            (
                "watching",
                started(&["/usr/bin/systemctl start atomos-pair-answer.path".to_owned()]),
            ),
            ("builder-packages", packages(kit)),
            ("ready", started(&["/usr/bin/true".to_owned()])),
        ],
        &mut units,
    );
    answer_units(at, commit, &mut units);
    units.push(credential_in(
        at,
        "systemd.unit-dropin.multi-user.target",
        "[Unit]\nWants=atomos-pair-ready.service\n",
    ));
    units
}

/// The builder's units that run once an answer is in the outbox, handed as
/// credentials in `at` into `units`: the lane's check of it, as the lane's
/// account, against `commit` and the build asked; what the outbox holds;
/// and the answer's files said on the console in hexadecimal.
fn answer_units(at: &Path, commit: &str, units: &mut Vec<Credential>) {
    let (build, release_keys) = RELEASED;
    let lane_account = format!("User={LANE}\nUMask=0007\n");
    let mut answered = vec![
        (
            "verified",
            format!(
                "{lane_account}{}",
                started(&[format!(
                    "{VERIFIER} verify {OUTBOX}/{ANSWER} {build} {commit} {release_keys}/{PUBLIC_KEY}"
                )])
            ),
        ),
        (
            "listed",
            started(&[format!(
                "/usr/bin/find {OUTBOX} -mindepth 1 -printf \"ATOMOS-PAIR-LISTED %%P %%u %%g %%m\\n\""
            )]),
        ),
    ];
    let exports: Vec<(String, String)> = [SUMS, CHECKS]
        .iter()
        .flat_map(|name| [(*name).to_owned(), exchange::signature(name)])
        .enumerate()
        .map(|(index, name)| {
            (
                format!("file-{index}"),
                format!(
                    "SyslogIdentifier=atomos-pair-file-{name}\n{}",
                    started(&[format!(
                        "/usr/bin/basenc --base16 -w0 {OUTBOX}/{ANSWER}/{name}"
                    )])
                ),
            )
        })
        .collect();
    answered.extend(
        exports
            .iter()
            .map(|(unit, text)| (unit.as_str(), text.clone())),
    );
    answered.push(("answered", started(&["/usr/bin/true".to_owned()])));
    let last = chained(at, answered, units);
    // The watch: an answer there starts a unit that stays, so that the
    // path, which starts it while the answer is there, starts it once.
    units.push(credential_in(
        at,
        "systemd.extra-unit.atomos-pair-answer.path",
        &format!(
            "[Unit]\nDescription=The deployed pair: an answer in the outbox\n\n[Path]\n\
             PathExists={OUTBOX}/{ANSWER}\nUnit=atomos-pair-answer-held.service\n"
        ),
    ));
    units.push(credential_in(
        at,
        "systemd.extra-unit.atomos-pair-answer-held.service",
        &format!(
            "[Unit]\nDescription=The deployed pair: the answer taken once\nWants={last}\n\n\
             [Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n"
        ),
    ));
}

/// The signer's host's units, handed as credentials in `at`: its setup --
/// the builder named in its hosts file, the placed files and the kit, the
/// payload let go of --, each claim, and the fetch, started as its timer
/// starts it; and, once the signer has signed, what the journal says of it.
fn signer_units(at: &Path, (kit, files): (&Kit, &Placed)) -> Vec<Credential> {
    let mut setup = mounted_and_wired("uid=0,gid=0,fmask=0077,dmask=0077");
    setup.push(format!(
        "/usr/bin/install -m 0644 {PAYLOAD}/hosts /etc/hosts"
    ));
    setup.push(
        "/usr/lib/systemd/systemd-networkd-wait-online --any --ipv4 --timeout=120".to_owned(),
    );
    setup.extend(installed(kit, files));
    setup.push(format!("/usr/bin/umount {PAYLOAD}"));
    let as_transport = format!("User={TRANSPORT}\n");
    let mut units = Vec::new();
    chained(
        at,
        vec![
            ("setup", started(&setup)),
            (
                "unread-release-key",
                format!(
                    "{as_transport}{}",
                    started(&["/usr/bin/test -r /etc/atomos/release-key".to_owned()])
                ),
            ),
            (
                "unread-transport-key",
                format!(
                    "{as_transport}{}",
                    started(&["/usr/bin/test -r /etc/atomos/release-transport-key".to_owned()])
                ),
            ),
            // A command asked of the builder by the transport's own key:
            // sshd's ForceCommand runs internal-sftp in its stead.
            (
                "unshelled",
                format!(
                    "StandardInput=null\n{}",
                    started(&[format!(
                        "/usr/bin/timeout 60 /usr/bin/ssh -i /etc/atomos/release-transport-key \
                         -o BatchMode=yes -o StrictHostKeyChecking=yes \
                         -o UserKnownHostsFile=/etc/atomos/release-known-hosts \
                         -o IdentitiesOnly=yes -o ConnectTimeout=10 -- {TRANSPORT}@{BUILDER} \
                         /usr/bin/printf %%s%%s {} {}",
                        REACHED.0, REACHED.1
                    )])
                ),
            ),
            ("packages", packages(kit)),
            (
                "fetch",
                started(&["/usr/bin/systemctl start atomos-release-fetch.service".to_owned()]),
            ),
            ("done", started(&["/usr/bin/true".to_owned()])),
        ],
        &mut units,
    );
    units.push(credential_in(
        at,
        "systemd.unit-dropin.atomos-release-sign.service",
        "[Unit]\nOnSuccess=atomos-pair-signed.service\n",
    ));
    units.push(credential_in(
        at,
        "systemd.extra-unit.atomos-pair-signed.service",
        &unit_text(
            "signed",
            None,
            &started(&[
                "/usr/bin/journalctl --sync".to_owned(),
                "/usr/bin/journalctl SYSLOG_IDENTIFIER=atomos-release-signer --output=json \
                 --output-fields=_UID,MESSAGE --no-pager"
                    .to_owned(),
            ]),
        ),
    ));
    units.push(credential_in(
        at,
        "systemd.unit-dropin.multi-user.target",
        "[Unit]\nWants=atomos-pair-done.service\n",
    ));
    units
}

/// How the test's unit `unit` ended, as it said in `said`: its result and
/// its status.
fn ended<'a>(said: &'a str, unit: &str) -> &'a str {
    let marker = format!("{ENDED}{unit} ");
    said.lines()
        .find_map(|line| line.split_once(marker.as_str()).map(|(_, end)| end.trim()))
        .unwrap_or_else(|| panic!("{unit} said nothing as it ended:\n{}", tail(said)))
}

/// The last lines of what a machine said, for a failure's message.
fn tail(said: &str) -> String {
    let lines: Vec<&str> = said.lines().collect();
    lines[lines.len().saturating_sub(120)..].join("\n")
}

/// What the builder's outbox held once the answer was there, as `find`
/// said it: each path from the outbox, with its owner, group and mode.
fn outbox_listing(said: &str) -> BTreeMap<String, (String, String, String)> {
    said.lines()
        .filter_map(|line| line.split_once("ATOMOS-PAIR-LISTED ").map(|(_, rest)| rest))
        .filter_map(|rest| {
            let words: Vec<&str> = rest.split_whitespace().collect();
            match words.as_slice() {
                [path, owner, group, mode] => Some((
                    (*path).to_owned(),
                    ((*owner).to_owned(), (*group).to_owned(), (*mode).to_owned()),
                )),
                _ => None,
            }
        })
        .collect()
}

/// The answer's file `name`, as the builder said it on its console, in
/// hexadecimal on one line under the name of its own unit.
fn exported(said: &str, name: &str) -> Vec<u8> {
    let marker = format!("atomos-pair-file-{name}[");
    let text = said
        .lines()
        .find_map(|line| {
            line.split_once(marker.as_str())
                .and_then(|(_, rest)| rest.split_once("]: "))
                .map(|(_, text)| text.trim())
                // Its unit's other lines -- how it ended -- under the same
                // name are no file's.
                .filter(|text| {
                    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
        })
        .unwrap_or_else(|| panic!("the builder did not say {name}:\n{}", tail(said)));
    hex::decode(text).unwrap_or_else(|why| panic!("{name}, as said: {why}"))
}

/// The user the signer ran as when it signed `commit`, as the signer's
/// host's journal says it, once the unit that reads it ended well.
fn signer_uid(said: &str, commit: &str) -> u32 {
    assert_eq!(ended(said, "signed"), "success 0", "{}", tail(said));
    let signed = format!("signed the release of {commit}");
    said.lines()
        .filter(|line| line.contains(&signed))
        .find_map(|line| {
            let (_, rest) = line.split_once("\"_UID\":\"")?;
            let (uid, _) = rest.split_once('"')?;
            uid.parse().ok()
        })
        .unwrap_or_else(|| {
            panic!(
                "the journal did not say who signed {commit}:\n{}",
                tail(said)
            )
        })
}
