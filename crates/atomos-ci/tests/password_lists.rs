// SPDX-License-Identifier: Apache-2.0

//! The job that builds the lists of compromised passwords again from their
//! pinned sources (decision 0270, roadmap M6.30), over a repository of the
//! test's own: a crate of the name the job builds, whose ignored test
//! stands in for the lists' build and reads the sources the job hands it,
//! and a cache already holding them, so that nothing is asked of the world
//! (§7). Its plan, its pass, and each way it fails or is cancelled.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use atomos_ci::machine::Machine;
use atomos_ci::model::Stage;
use atomos_ci::password_lists::{self, BOUNDS, Bounds};
use atomos_ci::plan::{self, Asked, GIB, Job, PASSWORD_LISTS, Tests, Work};
use atomos_ci::replay::Setting;
use atomos_ci::run::Outcome;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_syscall_process::supervision::Stop;
use atomos_task_grammar::model::Tier;

/// The source the fixture's record pins, and its SHA-256.
const SOURCE: (&str, &str) = (
    "a source password\n",
    "34c85154fb8bc8e330a35faea78a92a37e3be44057dd17849ce6215075bfab48",
);

/// The held-out list the fixture's record pins, and its SHA-256.
const HELD_OUT: (&str, &str) = (
    "a held-out password\n",
    "741a819af223afcf2141ebc27b5b4b5db9e41071d2a658f502ce82360ac53fdb",
);

/// The fixture's test: it reads both pinned lists from the directory the
/// job names, as the lists' build does, and is never asked to bless.
const READS: &str = "#[test]\n#[ignore = \"a measurement\"]\nfn \
                     the_shipped_lists_are_built_from_their_sources() {\n    let place = \
                     std::path::PathBuf::from(std::env::var_os(\"ATOMOS_PASSWORD_LISTS\").\
                     expect(\"named\"));\n    assert_eq!(std::fs::read_to_string(place.\
                     join(\"source.txt\")).expect(\"read\"), \"a source password\\n\");\n    \
                     assert_eq!(std::fs::read_to_string(place.join(\"held-out.txt\")).\
                     expect(\"read\"), \"a held-out password\\n\");\n    \
                     assert!(std::env::var_os(\"ATOMOS_BLESS\").is_none());\n}\n";

/// The fixture's test as one that runs long: it opens the FIFO
/// `FIXTURE_ENDED` names, waits two minutes, past which the job was asked
/// to end and has ended it, and only then writes into the FIFO that it
/// waited them out -- so that the FIFO's reader hears its end, and how it
/// ended, from the process itself.
const WAITS: &str = "#[test]\n#[ignore = \"a measurement\"]\nfn \
                     the_shipped_lists_are_built_from_their_sources() {\n    let mut ended = \
                     std::fs::OpenOptions::new().write(true).open(std::env::var_os(\
                     \"FIXTURE_ENDED\").expect(\"named\")).expect(\"opened\");\n    \
                     std::thread::sleep(std::time::Duration::from_secs(120));\n    \
                     std::io::Write::write_all(&mut ended, b\"waited out\").expect(\"written\");\n}\n";

/// A repository of the test's own and a cache beside it.
struct Lists {
    directory: tempfile::TempDir,
}

impl Lists {
    /// A workspace of the one crate, its test `shipped` being `test`, its
    /// record pinning both lists, and the cache holding them.
    fn new(test: &str) -> Self {
        let fixture = Self {
            directory: tempfile::tempdir().expect("a directory of the test's own"),
        };
        fixture.write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/atomos-password-policy\"]\nresolver = \"3\"\n",
        );
        fixture.write(
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"atomos-password-policy\"\nversion = \"0.0.0\"\n",
        );
        fixture.write(
            "crates/atomos-password-policy/Cargo.toml",
            "[package]\nname = \"atomos-password-policy\"\nversion = \"0.0.0\"\nedition = \
             \"2024\"\npublish = false\n",
        );
        fixture.write("crates/atomos-password-policy/src/lib.rs", "");
        fixture.write("crates/atomos-password-policy/tests/shipped.rs", test);
        fixture.write(
            password_lists::RECORD,
            &format!(
                "# the record\nsource\tsource.txt\t{}\thttps://lists.example/source.txt\n\
                 held-out\theld-out.txt\t{}\thttps://lists.example/held-out.txt\n\
                 built\tcommon\t8\tsource.txt\t{}\t1\n",
                SOURCE.1, HELD_OUT.1, SOURCE.1
            ),
        );
        let cache = format!("xdg/{}", password_lists::CACHE);
        fixture.write(&format!("{cache}/source.txt"), SOURCE.0);
        fixture.write(&format!("{cache}/held-out.txt"), HELD_OUT.0);
        fixture
    }

    fn root(&self) -> &Path {
        self.directory.path()
    }

    /// The cache, as the job finds it under the `XDG_CACHE_HOME` its
    /// environment names.
    fn cache(&self) -> PathBuf {
        self.root().join("xdg").join(password_lists::CACHE)
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.root().join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// What every program of the job is given: the build of the test's
    /// own, never instrumented by a coverage run the test may be part of;
    /// the cache's base directory; and asked to bless, which the job never
    /// lets through.
    fn environment(&self) -> Vec<(String, String)> {
        [
            ("RUSTC_WRAPPER", String::new()),
            ("RUSTC_WORKSPACE_WRAPPER", String::new()),
            ("RUSTFLAGS", String::new()),
            ("CARGO_ENCODED_RUSTFLAGS", String::new()),
            (
                "CARGO_TARGET_DIR",
                self.root().join("target").display().to_string(),
            ),
            (
                "XDG_CACHE_HOME",
                self.root().join("xdg").display().to_string(),
            ),
            (
                "FIXTURE_ENDED",
                self.root().join("ended").display().to_string(),
            ),
            ("ATOMOS_BLESS", "1".to_owned()),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
    }

    fn setting(&self, stop: bool) -> Setting {
        Setting {
            root: self.root().to_owned(),
            build: self.root().join(atomos_ci::replay::BUILD),
            environment: self.environment(),
            jobserver: Some(
                atomos_syscall_process::jobserver::Server::new_in(
                    self.root().parent().expect("the fixture's own directory"),
                    2,
                )
                .expect("a jobserver"),
            ),
            stop: {
                let stopped = Stop::new();
                if stop {
                    stopped.set();
                }
                Arc::new(stopped)
            },
        }
    }

    /// The job over `setting`, its cache `place`, within `bounds`: how it
    /// came out, and its log.
    fn judged_by(
        &self,
        setting: &Setting,
        place: Option<&Path>,
        bounds: Bounds,
    ) -> (Outcome, String) {
        let log = self.root().join("job.log");
        let outcome = password_lists::judged(
            setting,
            &Checked::Not(Unchecked::TestAuthority),
            place,
            std::fs::File::create(&log).expect("made"),
            bounds,
        );
        (outcome, std::fs::read_to_string(&log).expect("read"))
    }

    /// The job over the fixture and its cache.
    fn judged(&self, bounds: Bounds) -> (Outcome, String) {
        self.judged_by(&self.setting(false), Some(&self.cache()), bounds)
    }
}

/// Verifies: REQ-CI-607. Technique: equivalence partitioning by tier.
/// Oracle: the stage table of CONTRIBUTING §10 -- stage 3's mechanism stage
/// builds the lists again, a job of the driver's own beside the script's
/// tests; no other tier plans it.
#[test]
fn stage_3_builds_the_lists_of_compromised_passwords_again() {
    let machine = Machine {
        cores: 64,
        memory: 128 * GIB,
        key: "builder".to_owned(),
    };
    let planned = |tier| {
        plan::plan(
            &Asked {
                tier: Some(tier),
                ..Asked::default()
            },
            &machine,
            atomos_ci::inputs::Inputs::default(),
        )
        .jobs
    };
    let mechanism: Vec<(String, Work)> = planned(Tier::Release)
        .into_iter()
        .filter(|job| job.stage == Stage::Mechanism)
        .map(|job| (job.id(), job.work))
        .collect();
    assert_eq!(
        mechanism,
        [
            (
                "mechanism/tests".to_owned(),
                Work::Tests { affected: false }
            ),
            ("mechanism/password-lists".to_owned(), Work::PasswordLists),
            ("mechanism/loom".to_owned(), Work::Loom),
        ]
    );
    for tier in [Tier::Commit, Tier::Feature] {
        assert!(
            planned(tier)
                .iter()
                .all(|job| job.work != Work::PasswordLists),
            "{tier:?}"
        );
    }
    let job = Job {
        stage: Stage::Mechanism,
        name: "password-lists",
        work: Work::PasswordLists,
        need: PASSWORD_LISTS,
        why: String::new(),
        handed: &[],
        after: None,
    };
    assert_eq!(
        job.does(),
        "the lists of compromised passwords built again from their pinned sources, the driver's \
         own program: cargo xtask __job mechanism/password-lists"
    );
    // The driver's own program finds the job's work by its id, as the run
    // starts it (decision 0200: every job a program).
    assert!(Work::PasswordLists.is_own());
    assert_eq!(
        plan::own("mechanism/password-lists", &[]),
        Some(Work::PasswordLists)
    );
    assert_eq!(
        (
            PASSWORD_LISTS.tests,
            PASSWORD_LISTS.cores,
            PASSWORD_LISTS.build
        ),
        (Tests::Whole, 4, Some("target")),
        "its test program runs beside no other test job's, and its build the target's"
    );
}

/// Verifies: REQ-CI-607. Technique: the positive partition. Oracle:
/// specification -- the sources kept are taken as they are, the test run
/// by its name over them, never blessed, and the job passes.
#[test]
fn lists_their_kept_sources_make_pass() {
    let fixture = Lists::new(READS);
    let (outcome, log) = fixture.judged(BOUNDS);
    assert_eq!(outcome, Outcome::Passed, "{log}");
    assert!(
        log.contains("        source.txt: kept, its SHA-256 the one pinned\n")
            && log.contains("        held-out.txt: kept, its SHA-256 the one pinned\n")
            && log.contains("test the_shipped_lists_are_built_from_their_sources ... ok")
            && log.contains(&format!(
                "        the lists are what their sources in {} make, byte for byte\n",
                fixture.cache().display()
            )),
        "{log}"
    );
}

/// Verifies: REQ-CI-607, REQ-CI-12. Technique: state transition -- the job
/// asked to end while its test runs. Oracle: the outcome and the test's own
/// process -- the job is cancelled, and the test it ran is ended with it,
/// never left to wait its two minutes out.
#[test]
fn a_job_asked_to_end_while_its_test_runs_ends_the_test() {
    let fixture = Lists::new(WAITS);
    let ended = fixture.root().join("ended");
    let made = atomos_testkit::run::Run::new("mkfifo")
        .args([&ended])
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("asked");
    assert!(made.status.success(), "mkfifo: {made:?}");
    let setting = fixture.setting(false);
    // Its reader: opened once the test opens the FIFO to write, when the
    // job is asked to end, and read to the end every writer's close makes.
    let heard = std::thread::spawn({
        let (ended, stop) = (ended.clone(), Arc::clone(&setting.stop));
        move || {
            let mut reader = std::fs::File::open(ended).expect("opened");
            stop.set();
            let mut text = String::new();
            std::io::Read::read_to_string(&mut reader, &mut text).expect("read");
            text
        }
    });
    let (outcome, log) = fixture.judged_by(&setting, Some(&fixture.cache()), BOUNDS);
    // A writer of the test's own, opened and closed at once, so that a
    // reader whose test never opened the FIFO hears its end too.
    drop(
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&ended)
            .expect("opened"),
    );
    let heard = heard.join().expect("heard");
    assert_eq!(outcome, Outcome::Cancelled, "{log}");
    assert_eq!(heard, "", "the test's process was ended, not waited out");
}
/// Verifies: REQ-CI-607. Technique: error guessing -- the test failing,
/// absent, not building, and past each bound. Oracle: specification -- each
/// is a failure that says why, never a pass.
#[test]
fn a_test_that_fails_is_not_run_or_does_not_build_fails_the_job() {
    let failing = Lists::new(&READS.replace("a source password\\n\"", "another\\n\""));
    let (outcome, log) = failing.judged(BOUNDS);
    assert_eq!(
        outcome,
        Outcome::Failed(
            "the lists are not what their sources make: \
             the_shipped_lists_are_built_from_their_sources ended with status 101; what it said \
             is above (decision 0270)"
                .to_owned()
        ),
        "{log}"
    );
    let renamed = Lists::new(&READS.replace("fn the_shipped", "fn not_the_shipped"));
    let (outcome, log) = renamed.judged(BOUNDS);
    assert_eq!(
        outcome,
        Outcome::Failed(
            "the_shipped_lists_are_built_from_their_sources was not run: atomos-password-policy's \
             test shipped holds no test of that name, or passed it over (decision 0270)"
                .to_owned()
        ),
        "{log}"
    );
    let broken = Lists::new("fn not rust");
    let (outcome, log) = broken.judged(BOUNDS);
    assert_eq!(
        outcome,
        Outcome::Failed(
            "atomos-password-policy's test shipped did not build: cargo ended with status 101; \
             what it said is above (decision 0270)"
                .to_owned()
        ),
        "{log}"
    );
    let fixture = Lists::new(READS);
    let (outcome, _) = fixture.judged(Bounds {
        building: Duration::ZERO,
        ..BOUNDS
    });
    assert!(
        matches!(outcome, Outcome::Failed(ref why) if why.contains(" --no-run ran past its deadline of 0 s and was ended (decision 0270)")),
        "{outcome:?}"
    );
    // Built, then run past its bound.
    let (outcome, log) = fixture.judged(Bounds {
        testing: Duration::ZERO,
        ..BOUNDS
    });
    assert!(
        matches!(outcome, Outcome::Failed(ref why) if why.contains("ran past its deadline of 0 s and was ended (decision 0270)")),
        "{outcome:?}\n{log}"
    );
    // cargo that cannot be started: a variable past the kernel's bound.
    let mut setting = fixture.setting(false);
    setting.environment.push((
        "FIXTURE_PAST_THE_KERNEL_S_BOUND".to_owned(),
        "x".repeat(32 * 4096),
    ));
    let (outcome, _) = fixture.judged_by(&setting, Some(&fixture.cache()), BOUNDS);
    assert!(
        matches!(outcome, Outcome::Failed(ref why) if why.contains(" could not be started: Argument list too long")),
        "{outcome:?}"
    );
}

/// Verifies: REQ-CI-607. Technique: error guessing -- a source the cache
/// lacks, at an address the client cannot fetch. Oracle: specification --
/// the job fails naming the source and its address, and leaves nothing of
/// the fetch.
#[test]
fn a_source_the_cache_lacks_and_the_client_cannot_fetch_fails_the_job() {
    let fixture = Lists::new(READS);
    // An address the client refuses itself, a host no URL can name:
    // nothing is asked of a network (§7).
    fixture.write(
        password_lists::RECORD,
        &format!(
            "source\tsource.txt\t{}\thttps://[/source.txt\nheld-out\theld-out.txt\t{}\t\
             https://lists.example/held-out.txt\n",
            SOURCE.1, HELD_OUT.1
        ),
    );
    std::fs::remove_file(fixture.cache().join("source.txt")).expect("removed");
    let (outcome, log) = fixture.judged(BOUNDS);
    assert!(
        matches!(&outcome, Outcome::Failed(why)
            if why.starts_with("source.txt could not be fetched from https://[/source.txt: it was not answered: ")
                && why.ends_with(" (decision 0270)")),
        "{outcome:?} {log}"
    );
    assert!(
        !fixture.cache().join("source.txt").exists()
            && !fixture.cache().join(".source.txt.fetching").exists(),
        "nothing of the fetch is left"
    );
}

/// Verifies: REQ-CI-607; the coordinator's ruling on cifetch (2026-12-29,
/// decision 1). Technique: state transition, asked to end while a source
/// is fetched. Oracle: the job is cancelled, as every job of the driver is
/// (REQ-CI-12, decision 0200), at once, and nothing of the fetch is left.
/// The source's host is a socket of the test's own on the loopback that
/// holds the connection unaccepted and never answers: the fetch waits in
/// TLS's handshake, the job is asked to end once the connection waits on
/// the socket, and the stop, not the fetch's time of ten minutes, ends it.
#[test]
fn a_job_asked_to_end_while_a_source_is_fetched_is_cancelled() {
    let fixture = Lists::new(READS);
    let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("a socket of the test's own");
    let port = silent.local_addr().expect("its address").port();
    let setting = fixture.setting(false);
    let stop = Arc::clone(&setting.stop);
    let (ended, ending) = std::sync::mpsc::channel::<()>();
    let reached = std::thread::spawn(move || {
        // The connection the fetch makes waits on the socket, which takes
        // it in the kernel and never accepts it: nothing answers TLS's
        // handshake.
        assert!(
            atomos_testkit::peers::readable(&silent, atomos_testkit::timeout::Timeout::Answer),
            "the fetch reaches it"
        );
        let asked = std::time::Instant::now();
        stop.set();
        // Held open and silent until the job is judged.
        let _ = ending.recv_timeout(BOUNDS.fetching);
        drop(silent);
        asked
    });
    fixture.write(
        password_lists::RECORD,
        &format!(
            "source\tsource.txt\t{}\thttps://127.0.0.1:{port}/source.txt\nheld-out\theld-out.txt\t{}\t\
             https://lists.example/held-out.txt\n",
            SOURCE.1, HELD_OUT.1
        ),
    );
    std::fs::remove_file(fixture.cache().join("source.txt")).expect("removed");
    let (outcome, log) = fixture.judged_by(&setting, Some(&fixture.cache()), BOUNDS);
    let judged = std::time::Instant::now();
    // A job that never reached the socket leaves its thread waiting: one
    // connection of the test's own ends the wait, and the assertions below
    // say what the job did.
    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    ended.send(()).expect("the socket's thread waits");
    let asked = reached.join().expect("the socket's thread ended");
    assert_eq!(outcome, Outcome::Cancelled, "{log}");
    assert!(
        judged.saturating_duration_since(asked)
            < atomos_testkit::timeout::Timeout::Answer.duration(),
        "ended at once, not by its time of {:?}",
        BOUNDS.fetching
    );
    assert!(
        !fixture.cache().join("source.txt").exists()
            && !fixture.cache().join(".source.txt.fetching").exists(),
        "nothing of the fetch is left"
    );
}

/// Verifies: REQ-CI-607; the coordinator's ruling on cifetch (2026-12-29,
/// decision 1). Technique: fault injection -- the fetch a killed run left
/// beside a source the cache holds, and one that cannot be removed (a
/// directory of its name). Oracle: specification -- under the job's lock,
/// which says no other run writes it, the leftover is removed first and
/// said, the job passing as before; one that cannot be removed fails the
/// job, naming it.
#[test]
fn a_fetch_a_killed_run_left_is_removed_before_the_sources_are_taken() {
    let fixture = Lists::new(READS);
    let leftover = fixture.cache().join(".source.txt.fetching");
    std::fs::write(&leftover, b"half a source").expect("left");
    let (outcome, log) = fixture.judged(BOUNDS);
    assert_eq!(outcome, Outcome::Passed, "{log}");
    assert!(!leftover.exists(), "{log}");
    assert!(
        log.contains("source.txt: removed the fetch a run before left, .source.txt.fetching"),
        "{log}"
    );
    std::fs::create_dir_all(leftover.join("held")).expect("a directory of its name");
    let (outcome, log) = fixture.judged(BOUNDS);
    assert!(
        matches!(&outcome, Outcome::Failed(why)
            if why.starts_with(&format!("{} could not be removed: ", leftover.display()))
                && why.ends_with(" (decision 0270)")),
        "{outcome:?} {log}"
    );
}

/// Verifies: REQ-CI-607. Technique: error guessing -- what the job reads
/// and takes before any program. Oracle: specification -- a record that
/// cannot be read or is out of form, no cache, a cache that cannot be made,
/// and one another job holds past the bound each fail the job, saying why.
#[test]
fn a_record_or_a_cache_the_job_cannot_take_fails_it() {
    let fixture = Lists::new(READS);
    let unread = tempfile::tempdir().expect("a directory of the test's own");
    let elsewhere = Setting {
        root: unread.path().to_owned(),
        ..fixture.setting(false)
    };
    // The job as the run starts it, the person's cache never reached.
    let outcome = password_lists::run(
        &elsewhere,
        std::fs::File::create(unread.path().join("log")).expect("made"),
    );
    assert!(
        matches!(outcome, Outcome::Failed(ref why) if why.starts_with("crates/atomos-password-policy/data/sources.tsv could not be read, and the lists are built again from what it pins (decision 0270): ")),
        "{outcome:?}"
    );
    fixture.write(password_lists::RECORD, "source\tsource.txt\n");
    let (outcome, _) = fixture.judged(BOUNDS);
    assert_eq!(
        outcome,
        Outcome::Failed(
            "line 1 of crates/atomos-password-policy/data/sources.tsv is a source of 2 fields, \
             not of its kind, its name, its SHA-256 and its address (decision 0270)"
                .to_owned()
        )
    );
    let fixture = Lists::new(READS);
    let (outcome, _) = fixture.judged_by(&fixture.setting(false), None, BOUNDS);
    assert_eq!(
        outcome,
        Outcome::Failed(
            "neither XDG_CACHE_HOME nor HOME names an absolute path, and the sources are kept in \
             the person's cache (decision 0270)"
                .to_owned()
        )
    );
    let beneath = fixture.cache().join("source.txt").join("cache");
    let (outcome, _) = fixture.judged_by(&fixture.setting(false), Some(&beneath), BOUNDS);
    assert!(
        matches!(outcome, Outcome::Failed(ref why) if why.contains("could not be held for the sources: ") && why.ends_with(" (decision 0270)")),
        "{outcome:?}"
    );
    // Another job holds the cache, past the bound of the wait.
    let _held = atomos_ci::snapshot::adopted::alone(&fixture.cache(), Duration::ZERO)
        .expect("the cache held");
    let (outcome, _) = fixture.judged(Bounds {
        locking: Duration::ZERO,
        ..BOUNDS
    });
    assert!(
        matches!(outcome, Outcome::Failed(ref why) if why.starts_with(&format!("{} could not be held for the sources: ", fixture.cache().display()))),
        "{outcome:?}"
    );
}

/// Verifies: REQ-CI-607. Technique: state transition, asked to end
/// before its build. Oracle: the job is cancelled, as every job of the
/// driver is (REQ-CI-12, decision 0200).
#[test]
fn a_job_asked_to_end_is_cancelled() {
    let fixture = Lists::new(READS);
    let (outcome, _) = fixture.judged_by(&fixture.setting(true), Some(&fixture.cache()), BOUNDS);
    assert_eq!(outcome, Outcome::Cancelled);
}
