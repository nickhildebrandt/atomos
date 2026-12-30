// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask build release`, `build programs`, `release` and
//! `__release` end to end (decision 0115 as amended on
//! 2026-12-24, D-20261224-0010; roadmap M2.8, M2.10, M2.14): the program
//! run on repositories of the tests' own, whose `ci/release-package.sh` is
//! a script of the test's that makes a release's files as the test asks --
//! the same bytes whatever the surroundings, or the surroundings it was
//! built in, or a failure -- and on the build directories it left. A
//! release is built once: the release VM's build, in the reference
//! surroundings and naming the stage-3 run that tested it, is the commit's
//! alone and attested, and it is what the lane hands the signer and the
//! signer signs, held while its commit's release set is no root of the
//! epoch generator; the signer refuses to run but as its unit. A rebuild in
//! the changed surroundings, which reach it each of them, is compared with
//! another build byte for byte -- a test of repeatability, wherever the two
//! ran -- and a difference is named with `diffoscope`'s report kept.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use atomos_ci::release::provenance::Statement;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The release's own build, as the test's repository holds it: a package
/// of its version and commit, compiled where `--compile` asks it to, and --
/// where `ci/mode` says `surroundings` -- a second file saying what the
/// build was given; `broken` fails,
/// `misnamed` leaves a file no artefact may be named, `empty` leaves
/// nothing, and `slow` sleeps until it is ended, its processes written
/// down.
const PACKAGE_SCRIPT: &str = r#"#!/bin/bash
set -eu
compiled=0
if [ "$1" = --compile ]; then compiled=1; shift; fi
out=$1 version=$2
mkdir -p "$out"
mode="$(cat ci/mode)"
case "$mode" in
    slow)
        sleep 600 &
        echo "$$ $!" > "$out/../pids.part" && mv "$out/../pids.part" "$out/../pids"
        wait; exit 0 ;;
    broken) echo "release-package: the build broke" >&2; exit 4 ;;
    misnamed) : > "$out/a b"; exit 0 ;;
    empty) exit 0 ;;
esac
printf 'atomos %s of %s\n' "$version" "$(git rev-parse HEAD)" > "$out/atomos_${version}_amd64.deb"
checkout="$(stat -c %a ci/mode)"
if [ "$mode" = surroundings ]; then
    printf 'zone=%s\nlocale=%s\nmask=%s\njobs=%s\nuser=%s\nhome=%s\ncheckout=%s\n' \
        "$(date +%z)" "${LC_ALL:-}" "$(umask)" "${CARGO_BUILD_JOBS:-}" "${USER:-}" "$HOME" \
        "$checkout" > "$out/surroundings.txt"
    printf 'path=%s\ntarget=%s\ninherited=%s\nepoch=%s\ncompiled=%s\n' "$PWD" \
        "${CARGO_TARGET_DIR:-}" "${RUSTFLAGS:-}${RUSTC_WRAPPER:-}${CARGO_ENCODED_RUSTFLAGS:-}" \
        "$SOURCE_DATE_EPOCH" "$compiled" >> "$out/surroundings.txt"
fi
"#;

/// The stage-3 run the release VM's builds name.
const RUN: &str = "stage3-run-1";

/// When the tests' commits were made: 2026-12-22, 10:00 UTC.
const MADE: &str = "2026-12-22T10:00:00Z";

/// What a program said, and how it ended.
struct Answered {
    status: Option<i32>,
    output: String,
    errors: String,
}

/// A project of a test's own -- a repository -- whose release's build is in
/// `mode`.
struct Project {
    directory: tempfile::TempDir,
}

impl Project {
    fn new(mode: &str) -> Self {
        let fixture = Self {
            directory: tempfile::tempdir().expect("a directory of the test's own"),
        };
        let root = fixture.root();
        fs::create_dir_all(root.join("ci")).expect("made");
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"0.1.0\"\n",
        )
        .expect("written");
        if mode != "lockless" {
            fs::write(root.join("Cargo.lock"), "version = 4\n").expect("written");
        }
        fs::write(root.join("ci/release-package.sh"), PACKAGE_SCRIPT).expect("written");
        fs::write(root.join("ci/mode"), format!("{mode}\n")).expect("written");
        fixture.git(&["init", "--quiet", "--initial-branch=main"]);
        fixture.git(&["add", "--all"]);
        fixture.git(&["commit", "--quiet", "--message", "a release"]);
        fixture
    }

    fn root(&self) -> PathBuf {
        self.directory.path().join("repository")
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    /// Git asked in the repository; what it said.
    fn git(&self, arguments: &[&str]) -> String {
        let said = Run::new("git")
            .args(arguments)
            .current_dir(self.root())
            .env("GIT_AUTHOR_NAME", "atomos")
            .env("GIT_AUTHOR_EMAIL", "tests@atomos.invalid")
            .env("GIT_COMMITTER_NAME", "atomos")
            .env("GIT_COMMITTER_EMAIL", "tests@atomos.invalid")
            .env("GIT_AUTHOR_DATE", MADE)
            .env("GIT_COMMITTER_DATE", MADE)
            .timeout(Timeout::Answer)
            .output()
            .expect("git ran");
        assert!(said.status.success(), "git {arguments:?}");
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// `cargo xtask <arguments>` in the repository -- `build release`,
    /// `release verify`, or the units' `__release request` and `__release
    /// sign` -- with `environment` beside the test's.
    fn xtask(&self, arguments: &[&OsStr], environment: &[(&str, &OsStr)]) -> Answered {
        let mut run = Run::new(PROGRAM)
            .args(arguments)
            .current_dir(self.root())
            .timeout(Timeout::Build);
        for (name, value) in environment {
            run = run.env(name, value);
        }
        let said = run.output().expect("the program ran");
        Answered {
            status: said.status.code(),
            output: String::from_utf8_lossy(&said.stdout).into_owned(),
            errors: String::from_utf8_lossy(&said.stderr).into_owned(),
        }
    }

    /// `build release` of `main` in `environment`, into `builds`, from a
    /// caller -- stage 3, whose target directory is `stage-3-target` --
    /// whose environment would have the compiler do more, and another time.
    fn build(&self, environment: &str, builds: &Path) -> Answered {
        let tested: &[&OsStr] = if environment == "reference" {
            &[OsStr::new("--tested-by"), OsStr::new(RUN)]
        } else {
            &[]
        };
        let words: Vec<&OsStr> = [
            OsStr::new("build"),
            OsStr::new("release"),
            OsStr::new("--environment"),
            OsStr::new(environment),
        ]
        .into_iter()
        .chain(tested.iter().copied())
        .chain([OsStr::new("--into"), builds.as_os_str(), OsStr::new("main")])
        .collect();
        self.xtask(
            &words,
            &[
                ("RUSTFLAGS", OsStr::new("--cfg=inherited")),
                ("RUSTC_WRAPPER", OsStr::new("inherited-wrapper")),
                ("CARGO_ENCODED_RUSTFLAGS", OsStr::new("--cfg=inherited")),
                ("SOURCE_DATE_EPOCH", OsStr::new("1")),
                ("CARGO_TARGET_DIR", self.path("stage-3-target").as_os_str()),
            ],
        )
    }
}

/// A build's statement, read.
fn statement(directory: &Path) -> Statement {
    Statement::read(&fs::read_to_string(directory.join("provenance.json")).expect("read"))
        .expect("a statement")
}

/// Every file a build left in `directory` readable as every release file
/// is, whatever mask it was built under.
fn readable_as_released(directory: &Path) {
    for entry in fs::read_dir(directory).expect("read") {
        let entry = entry.expect("an entry");
        let mode = entry.metadata().expect("there").permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o644,
            "{}",
            entry.file_name().display()
        );
    }
}

#[test]
fn a_release_is_built_from_its_commit_alone_listed_and_attested_and_not_built_twice() {
    // Specification, decision 0115 §1 and the module: a checkout of the
    // commit of its own, the version the commit's day's, every artefact in
    // SHA256SUMS and a subject of the statement.
    let fixture = Project::new("same");
    let commit = fixture.git(&["rev-parse", "HEAD"]);
    let builds = fixture.path("builds");
    let said = fixture.build("reference", &builds);
    assert_eq!(said.status, Some(0), "{}", said.errors);
    let built = builds.join(&commit);
    assert!(
        said.errors.contains(&format!("built: {}", built.display())),
        "{}",
        said.errors
    );
    let package = "atomos_0.1.0-nightly.20261222_amd64.deb";
    assert_eq!(
        fs::read_to_string(built.join(package)).expect("the package"),
        format!("atomos 0.1.0-nightly.20261222 of {commit}\n")
    );
    let sums = fs::read_to_string(built.join("SHA256SUMS")).expect("the list");
    assert!(sums.ends_with(&format!("  {package}\n")), "{sums}");
    let read = statement(&built);
    assert_eq!(read.commit(), commit);
    let definition = &read.predicate.build_definition;
    assert_eq!(
        definition.external_parameters.version,
        "0.1.0-nightly.20261222"
    );
    assert_eq!(
        definition.internal_parameters.source_date_epoch.to_string(),
        fixture.git(&["log", "-1", "--format=%ct"])
    );
    assert_eq!(definition.internal_parameters.environment, "reference");
    assert!(definition.internal_parameters.toolchain[0].starts_with("rustc "));
    assert_eq!(read.subject.len(), 1);
    assert_eq!(read.subject[0].name, package);
    assert_eq!(read.subject[0].digest.sha256, sums[..64]);
    assert!(read.builder().starts_with("urn:atomos:builder:"));
    assert!(read.lock().is_some());
    // The build's log kept beside it as evidence.
    assert!(builds.join(format!("{commit}.work/build.log")).is_file());
    let again = fixture.build("reference", &builds);
    assert_eq!(again.status, Some(0));
    assert!(
        again
            .errors
            .contains(&format!("built before: {}", built.display())),
        "{}",
        again.errors
    );
}

#[test]
fn the_changed_surroundings_reach_the_build_each_of_them_and_its_difference_is_named() {
    // Metamorphic (Q-328, M2.8): the same commit built in the reference
    // and in the changed surroundings; what reaches the build differs in
    // every setting the change names -- the cores, the user, the home, the
    // mask and the checkout's modes it made, the paths -- and the comparison
    // refuses naming the file that took them in. The zone and the locale are
    // not varied: ci/release-package.sh fixes them, and its mask, itself.
    let fixture = Project::new("surroundings");
    let commit = fixture.git(&["rev-parse", "HEAD"]);
    let (reference, changed) = (fixture.path("reference"), fixture.path("changed"));
    for (environment, builds) in [("reference", &reference), ("changed", &changed)] {
        let said = fixture.build(environment, builds);
        assert_eq!(said.status, Some(0), "{}", said.errors);
    }
    let given = |builds: &Path| -> Vec<String> {
        fs::read_to_string(builds.join(&commit).join("surroundings.txt"))
            .expect("read")
            .lines()
            .map(str::to_owned)
            .collect()
    };
    let (one, other) = (given(&reference), given(&changed));
    assert_eq!(one[..2], other[..2]);
    assert_eq!(
        (one[2].as_str(), other[2].as_str()),
        ("mask=0022", "mask=0077")
    );
    // Half the cores, and never none.
    let jobs = |line: &str| -> usize {
        line.strip_prefix("jobs=")
            .and_then(|jobs| jobs.parse().ok())
            .expect("a number of jobs")
    };
    assert_eq!(jobs(&other[3]), (jobs(&one[3]) / 2).max(1));
    assert_eq!(other[4], "user=atomos-rebuild");
    assert_ne!(one[4], other[4]);
    assert_eq!(
        other[5],
        format!(
            "home={}",
            changed.join(format!("{commit}.work/home")).display()
        )
    );
    // The rebuild's own checkout made under its mask; the reference's is
    // stage 3's, as it stands.
    assert_eq!(other[6], "checkout=600");
    // Decision 0115 §1: the release VM packages stage 3's programs, in its
    // checkout and target directory, compiling nothing; the rebuild
    // compiles anew in a checkout and target directory elsewhere. Neither
    // takes the caller's compiler settings; both the commit's time.
    let work = |builds: &Path| builds.join(format!("{commit}.work")).display().to_string();
    assert_eq!(one[7], format!("path={}", fixture.root().display()));
    assert_eq!(
        one[8],
        format!("target={}", fixture.path("stage-3-target").display())
    );
    assert_eq!(
        (one[11].as_str(), other[11].as_str()),
        ("compiled=0", "compiled=1")
    );
    assert_eq!(
        other[7],
        format!("path={}/elsewhere/atomos-rebuilt", work(&changed))
    );
    assert_eq!(
        other[8],
        format!("target={}/elsewhere/target-rebuilt", work(&changed))
    );
    let epoch = format!("epoch={}", fixture.git(&["log", "-1", "--format=%ct"]));
    for given in [&one, &other] {
        assert_eq!(given[9], "inherited=");
        assert_eq!(given[10], epoch);
    }
    let surroundings = &statement(&changed.join(&commit))
        .predicate
        .build_definition
        .internal_parameters
        .surroundings;
    assert!(
        surroundings.contains(&"USER=atomos-rebuild".to_owned()),
        "{surroundings:?}"
    );
    readable_as_released(&changed.join(&commit));
    let said = fixture.xtask(
        &[
            OsStr::new("release"),
            OsStr::new("verify"),
            reference.join(&commit).as_os_str(),
            changed.join(&commit).as_os_str(),
        ],
        &[],
    );
    assert_eq!(said.status, Some(1));
    assert!(
        said.errors
            .contains("surroundings.txt differs: the first build made SHA-256 "),
        "{}",
        said.errors
    );
}

#[test]
fn two_builds_of_the_same_bytes_agree_wherever_they_ran() {
    // Equivalence class of a repeatable build (D-20261224-0010): the
    // release VM's package and a rebuild in the changed surroundings, both
    // made by this one machine, agree in either order -- a comparison is a
    // test of repeatability, and the same machine may run both builds.
    let fixture = Project::new("same");
    let commit = fixture.git(&["rev-parse", "HEAD"]);
    let (first, second) = (fixture.path("first"), fixture.path("second"));
    for (environment, builds) in [("reference", &first), ("changed", &second)] {
        assert_eq!(fixture.build(environment, builds).status, Some(0));
    }
    let (first, second) = (first.join(&commit), second.join(&commit));
    assert_eq!(statement(&first).builder(), statement(&second).builder());
    for (one, other) in [(&first, &second), (&second, &first)] {
        let said = fixture.xtask(
            &[
                OsStr::new("release"),
                OsStr::new("verify"),
                one.as_os_str(),
                other.as_os_str(),
            ],
            &[],
        );
        assert_eq!(said.status, Some(0), "{}", said.errors);
        assert!(
            said.errors.contains(&format!(
                "the two builds agree on 1 artefact(s) of {commit}"
            )),
            "{}",
            said.errors
        );
    }
}

#[test]
fn a_rebuild_lays_its_checkout_s_sysroot_first_and_fails_where_it_cannot() {
    // Requirement: the release lane lays the sysroot by itself
    // (zfssysroot, item 3). Technique: a commit that pins a component,
    // rebuilt with a cargo of the test's own that says what it was asked,
    // where, into which target directory, and answers as told. Oracle:
    // what it was asked, the release left or not, and what is said.
    let fixture = Project::new("same");
    fs::create_dir_all(fixture.root().join("crates/atomos-sysroot/data")).expect("made");
    fs::write(
        fixture
            .root()
            .join("crates/atomos-sysroot/data/openzfs.pin"),
        "",
    )
    .expect("written");
    fixture.git(&["add", "--all"]);
    fixture.git(&["commit", "--quiet", "--message", "a sysroot"]);
    let commit = fixture.git(&["rev-parse", "HEAD"]);
    let (cargo, asked) = (fixture.path("cargo"), fixture.path("asked"));
    atomos_testkit::executable::write(
        &cargo,
        "#!/bin/sh\necho \"$* in=$PWD target=$CARGO_TARGET_DIR sysroot=${ATOMOS_SYSROOT:-none}\" >> \"$FIXTURE_ASKED\"\nexit \"$FIXTURE_ANSWER\"\n",
        0o755,
    );
    let rebuilt = |builds: &Path, answer: &str| {
        let words = [
            OsStr::new("build"),
            OsStr::new("release"),
            OsStr::new("--environment"),
            OsStr::new("changed"),
            OsStr::new("--into"),
            builds.as_os_str(),
            OsStr::new("main"),
        ];
        fixture.xtask(
            &words,
            &[
                ("CARGO", cargo.as_os_str()),
                ("FIXTURE_ASKED", asked.as_os_str()),
                ("FIXTURE_ANSWER", OsStr::new(answer)),
                // The caller's own sysroot, which the rebuild's checkout
                // never takes: its cargo names its own.
                ("ATOMOS_SYSROOT", OsStr::new("/caller/target/sysroot")),
            ],
        )
    };

    let builds = fixture.path("laid");
    let said = rebuilt(&builds, "0");
    assert_eq!(said.status, Some(0), "{}", said.errors);
    let work = builds.join(format!("{commit}.work"));
    assert_eq!(
        fs::read_to_string(&asked).expect("asked"),
        format!(
            "run --quiet --package atomos-manual-build -- build sysroot in={} target={} \
             sysroot=none\n",
            work.join("elsewhere/atomos-rebuilt").display(),
            work.join("elsewhere/target-rebuilt").display()
        )
    );
    assert!(builds.join(&commit).join("SHA256SUMS").is_file());

    let builds = fixture.path("unlaid");
    let said = rebuilt(&builds, "3");
    assert_eq!(said.status, Some(1));
    assert!(
        said.errors
            .contains("cargo xtask build sysroot failed with status 3; its log is "),
        "{}",
        said.errors
    );
    assert!(!builds.join(&commit).exists());

    // The release lane's own build compiles nothing, and lays nothing.
    fs::write(&asked, "").expect("emptied");
    let said = fixture.xtask(
        &[
            OsStr::new("build"),
            OsStr::new("release"),
            OsStr::new("--tested-by"),
            OsStr::new(RUN),
            OsStr::new("--into"),
            fixture.path("reference").as_os_str(),
            OsStr::new("main"),
        ],
        &[
            ("CARGO", cargo.as_os_str()),
            ("FIXTURE_ASKED", asked.as_os_str()),
            ("FIXTURE_ANSWER", OsStr::new("3")),
        ],
    );
    assert_eq!(said.status, Some(0), "{}", said.errors);
    assert_eq!(fs::read_to_string(&asked).expect("asked"), "");
}

#[test]
fn a_build_that_fails_or_leaves_no_artefact_s_name_leaves_no_release() {
    for (mode, expected) in [
        (
            "broken",
            "ci/release-package.sh failed with status 4; its log is ",
        ),
        (
            "misnamed",
            "the build left a b, which is no artefact's file name",
        ),
        ("empty", "the build left no artefact"),
    ] {
        let fixture = Project::new(mode);
        let commit = fixture.git(&["rev-parse", "HEAD"]);
        let builds = fixture.path("builds");
        let said = fixture.build("reference", &builds);
        assert_eq!(said.status, Some(1), "{mode}");
        assert!(said.errors.contains(expected), "{mode}: {}", said.errors);
        assert!(!builds.join(&commit).exists(), "{mode}");
        if mode == "broken" {
            let log = fs::read_to_string(builds.join(format!("{commit}.work/build.log")))
                .expect("the log");
            assert!(log.contains("release-package: the build broke"), "{log}");
        }
    }
    let fixture = Project::new("same");
    let said = fixture.build("reference", &fixture.path("builds")).status;
    assert_eq!(said, Some(0));
    let said = fixture.xtask(
        &[
            OsStr::new("build"),
            OsStr::new("release"),
            OsStr::new("--tested-by"),
            OsStr::new(RUN),
            OsStr::new("--into"),
            fixture.path("builds").as_os_str(),
            OsStr::new("no-such-revision"),
        ],
        &[],
    );
    assert_eq!(said.status, Some(1));
    assert!(said.errors.contains("git rev-parse"), "{}", said.errors);

    // Decision 0115 §1: the release VM packages what stage 3 tested, the
    // commit its checkout holds; asked for another, it refuses, and the
    // rebuild, which checks the commit out itself, builds it.
    let tested = fixture.git(&["rev-parse", "HEAD"]);
    fixture.git(&["commit", "--quiet", "--allow-empty", "--message", "after"]);
    let head = fixture.git(&["rev-parse", "HEAD"]);
    let earlier = |environment: &str| {
        let builds = fixture.path(environment);
        let mut words = vec![
            OsStr::new("build"),
            OsStr::new("release"),
            OsStr::new("--environment"),
            OsStr::new(environment),
        ];
        if environment == "reference" {
            words.extend([OsStr::new("--tested-by"), OsStr::new(RUN)]);
        }
        words.extend([
            OsStr::new("--into"),
            builds.as_os_str(),
            OsStr::new(tested.as_str()),
        ]);
        fixture.xtask(&words, &[])
    };
    let said = earlier("reference");
    assert_eq!(said.status, Some(1));
    assert!(
        said.errors
            .contains(&format!("the checkout holds {head}, not {tested}")),
        "{}",
        said.errors
    );
    assert!(!fixture.path("reference").join(&tested).exists());
    assert_eq!(earlier("changed").status, Some(0));
    assert!(
        fixture
            .path("changed")
            .join(&tested)
            .join("SHA256SUMS")
            .is_file()
    );
}

#[test]
fn diffoscope_s_report_on_the_first_difference_is_kept_or_its_absence_said() {
    // diffoscope's answers -- different, the same, broken, not started --
    // by a stand-in of its command line: `--text <report> <first>
    // <second>`, status 1 where the two differ. A file one side lacks is
    // the next test's.
    let fixture = Project::new("surroundings");
    let commit = fixture.git(&["rev-parse", "HEAD"]);
    let (first, second) = (fixture.path("first"), fixture.path("second"));
    for (environment, builds) in [("reference", &first), ("changed", &second)] {
        assert_eq!(fixture.build(environment, builds).status, Some(0));
    }
    let (first, second) = (first.join(&commit), second.join(&commit));
    let tools = fixture.path("tools");
    fs::create_dir_all(&tools).expect("made");
    let evidence = fixture.path("evidence");
    let compare = |path: &Path| {
        fixture.xtask(
            &[
                OsStr::new("release"),
                OsStr::new("verify"),
                OsStr::new("--evidence"),
                evidence.as_os_str(),
                first.as_os_str(),
                second.as_os_str(),
            ],
            &[("PATH", path.as_os_str())],
        )
    };
    let report = evidence.join("surroundings.txt.diffoscope.txt");
    for (status, expected) in [
        (
            1,
            format!("diffoscope's report is kept in {}", report.display()),
        ),
        (
            0,
            "diffoscope finds no difference though the sums differ".to_owned(),
        ),
        (
            2,
            "no report of diffoscope's: diffoscope ended with status 2: it broke".to_owned(),
        ),
    ] {
        atomos_testkit::executable::write(
            tools.join("diffoscope"),
            format!(
                "#!/bin/bash\n[ \"$1 $2 $3\" = '--max-report-size 16777216 --text' ] || exit 9\nprintf 'compared %s with %s\\n' \"$5\" \"$6\" > \"$4\"\necho it broke >&2\nexit {status}\n"
            ),
            0o755,
        );
        let said = compare(&tools);
        assert_eq!(said.status, Some(1));
        assert!(
            said.errors.contains("surroundings.txt differs"),
            "{}",
            said.errors
        );
        assert!(said.errors.contains(&expected), "{}", said.errors);
    }
    assert_eq!(
        fs::read_to_string(&report).expect("kept"),
        format!(
            "compared {} with {}\n",
            first.join("surroundings.txt").display(),
            second.join("surroundings.txt").display()
        )
    );
    let said = compare(&fixture.path("nothing"));
    assert!(
        said.errors
            .contains("no report of diffoscope's: diffoscope --max-report-size 16777216 --text "),
        "{}",
        said.errors
    );
    assert!(
        said.errors.contains(" could not be started: "),
        "{}",
        said.errors
    );
    // The refusal kept first, beside the report: what keeps the build out
    // of its builder's rotation until the report is there.
    assert!(
        fs::read_to_string(evidence.join("refusal.txt"))
            .expect("kept")
            .starts_with("surroundings.txt differs: "),
    );
    // Where the evidence cannot be kept, the refusal says so and stands.
    let said = fixture.xtask(
        &[
            OsStr::new("release"),
            OsStr::new("verify"),
            OsStr::new("--evidence"),
            first.join("SHA256SUMS").join("evidence").as_os_str(),
            first.as_os_str(),
            second.as_os_str(),
        ],
        &[("PATH", tools.as_os_str())],
    );
    assert_eq!(said.status, Some(1));
    assert!(
        said.errors.contains(&format!(
            "no report of diffoscope's: {} could not be written: ",
            first.join("SHA256SUMS/evidence/refusal.txt").display()
        )),
        "{}",
        said.errors
    );
}

#[test]
fn an_artefact_one_build_alone_made_is_refused_and_no_diffoscope_is_asked() {
    // diffoscope's third answer: the artefact is not there on one side,
    // so there is nothing to compare -- said, and diffoscope not started,
    // where no diffoscope could be (PATH empty).
    let fixture = Project::new("surroundings");
    let commit = fixture.git(&["rev-parse", "HEAD"]);
    let (first, second) = (fixture.path("first"), fixture.path("second"));
    for (environment, builds) in [("reference", &first), ("changed", &second)] {
        assert_eq!(fixture.build(environment, builds).status, Some(0));
    }
    let (first, second) = (first.join(&commit), second.join(&commit));
    let sums = second.join("SHA256SUMS");
    let listed = fs::read_to_string(&sums).expect("the list");
    let kept: String = listed
        .split_inclusive('\n')
        .filter(|line| !line.ends_with("  surroundings.txt\n"))
        .collect();
    assert_ne!(kept, listed);
    fs::write(&sums, kept).expect("written");
    fs::remove_file(second.join("surroundings.txt")).expect("removed");
    let evidence = fixture.path("evidence");
    let said = fixture.xtask(
        &[
            OsStr::new("release"),
            OsStr::new("verify"),
            OsStr::new("--evidence"),
            evidence.as_os_str(),
            first.as_os_str(),
            second.as_os_str(),
        ],
        &[("PATH", fixture.path("nothing").as_os_str())],
    );
    assert_eq!(said.status, Some(1));
    assert!(
        said.errors.contains(&format!(
            "surroundings.txt was made by the first build alone: it is not reproduced; {} is not there, so diffoscope has nothing to compare",
            second.join("surroundings.txt").display()
        )),
        "{}",
        said.errors
    );
    assert!(evidence.join("refusal.txt").is_file());
    assert!(!evidence.join("surroundings.txt.diffoscope.txt").exists());
}

#[test]
fn a_lane_that_cannot_sum_the_statement_writes_no_checks_and_hands_nothing_over() {
    // CHECKS.txt names the build's statement by its SHA-256: where openssl,
    // which sums it, cannot be started, the lane refuses before any request
    // is made. Git and sha256sum stay on the path: the commit, its root
    // and the SHA-256 of its lock list are read first.
    let fixture = Project::new("same");
    rooted(&fixture);
    let build = release_build(&fixture);
    let tools = fixture.path("git-alone");
    fs::create_dir_all(&tools).expect("made");
    let path = std::env::var_os("PATH").expect("a PATH");
    for program in ["git", "sha256sum"] {
        let found = std::env::split_paths(&path)
            .map(|directory| directory.join(program))
            .find(|candidate| candidate.is_file())
            .expect("on the PATH");
        std::os::unix::fs::symlink(found, tools.join(program)).expect("linked");
    }
    let exchange = fixture.path("exchange");
    let said = fixture.xtask(
        &[
            OsStr::new("__release"),
            OsStr::new("request"),
            OsStr::new("main"),
            build.as_os_str(),
            exchange.as_os_str(),
        ],
        &[("PATH", tools.as_os_str())],
    );
    assert_eq!(said.status, Some(1), "{}", said.errors);
    assert!(
        said.errors.contains(
            "openssl did not sum a statement: openssl dgst -sha256 -r could not be started"
        ),
        "{}",
        said.errors
    );
    assert!(!exchange.join("request").exists());
    assert!(!exchange.join("request.part").exists());
}

#[test]
fn an_attested_release_build_is_held_while_its_release_set_is_no_root() {
    // The publication's precondition, end to end: status 2, and why; and a
    // build directory that is not there is refused as unread.
    let fixture = Project::new("same");
    let commit = fixture.git(&["rev-parse", "HEAD"]);
    let build = release_build(&fixture);
    let said = fixture.xtask(
        &[
            OsStr::new("__release"),
            OsStr::new("request"),
            OsStr::new("--keys"),
            fixture.path("keys").as_os_str(),
            OsStr::new("main"),
            build.as_os_str(),
            fixture.path("exchange").as_os_str(),
        ],
        &[],
    );
    assert_eq!(said.status, Some(2), "{}", said.errors);
    assert!(
        said.errors.contains(&format!(
            "the build is attested, and nothing is signed: {commit} holds no crates/atomos-epoch/data/resolved-features.tsv"
        )),
        "{}",
        said.errors
    );
    let said = fixture.xtask(
        &[
            OsStr::new("__release"),
            OsStr::new("request"),
            OsStr::new("main"),
            fixture.path("nowhere").as_os_str(),
            fixture.path("exchange").as_os_str(),
        ],
        &[],
    );
    assert_eq!(said.status, Some(1));
    assert!(
        said.errors.contains("nowhere/SHA256SUMS could not be read"),
        "{}",
        said.errors
    );
}

#[test]
fn the_signer_runs_only_as_its_unit_and_signs_nothing_without_a_request() {
    let fixture = Project::new("same");
    let exchange = fixture.path("exchange");
    fs::create_dir_all(&exchange).expect("made");
    let sign = |environment: &[(&str, &OsStr)]| {
        fixture.xtask(
            &[
                OsStr::new("__release"),
                OsStr::new("sign"),
                exchange.as_os_str(),
            ],
            environment,
        )
    };
    let unopened = Run::new(PROGRAM)
        .args([
            OsStr::new("__release"),
            OsStr::new("sign"),
            exchange.as_os_str(),
        ])
        .env_remove("CREDENTIALS_DIRECTORY")
        .timeout(Timeout::Answer)
        .output()
        .expect("the program ran");
    assert_eq!(unopened.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&unopened.stderr)
            .contains("no CREDENTIALS_DIRECTORY: the signer runs as its unit"),
    );
    let said = sign(&[(
        "CREDENTIALS_DIRECTORY",
        fixture.path("credentials").as_os_str(),
    )]);
    assert_eq!(said.status, Some(0));
    assert!(
        said.errors.contains("no request to sign"),
        "{}",
        said.errors
    );
    // A command of no such name, and a former one: refused at the usage
    // status, nothing on standard output, the help pointed to; the former
    // as any unknown word (decision 0082).
    for (words, said_too) in [
        (["release", "publish"], "Try 'cargo xtask release --help'"),
        (["release", "sign"], "Try 'cargo xtask release --help'"),
        (["release", "compare"], "unknown command 'compare'"),
        (["release", "build"], "unknown command 'build'"),
        (["release", "programs"], "unknown command 'programs'"),
    ] {
        let said = fixture.xtask(&words.map(OsStr::new), &[]);
        assert_eq!(said.status, Some(3), "{words:?}: {}", said.errors);
        assert!(said.errors.contains(said_too), "{words:?}: {}", said.errors);
        assert_eq!(said.output, "");
    }
    // The release VM's build names the run that tested it: said by the
    // command, at the usage status.
    let said = fixture.xtask(
        &["build", "release", "--into", "builds", "main"].map(OsStr::new),
        &[],
    );
    assert_eq!(said.status, Some(3), "{}", said.errors);
    assert!(
        said.errors.contains(
            "cargo xtask build release: the release VM's build names the stage-3 run that tested it"
        ),
        "{}",
        said.errors
    );
}

/// A hybrid key of the test's own, made with openssl: its private halves in
/// a credentials directory, as the signer's unit has systemd open them, its
/// public halves in a directory of their own.
fn key(fixture: &Project) -> (PathBuf, PathBuf) {
    let (credentials, public) = (fixture.path("credentials"), fixture.path("keys"));
    for directory in [&credentials, &public] {
        fs::create_dir_all(directory).expect("made");
    }
    for (half, algorithm) in [("ed25519", "ED25519"), ("mldsa87", "ML-DSA-87")] {
        let private = credentials.join(format!("atomos-release-{half}"));
        let pem = public.join(format!("release-key-{half}.pem"));
        for arguments in [
            vec![
                OsStr::new("genpkey"),
                OsStr::new("-algorithm"),
                OsStr::new(algorithm),
                OsStr::new("-out"),
                private.as_os_str(),
            ],
            vec![
                OsStr::new("pkey"),
                OsStr::new("-in"),
                private.as_os_str(),
                OsStr::new("-pubout"),
                OsStr::new("-out"),
                pem.as_os_str(),
            ],
        ] {
            let said = Run::new("openssl")
                .args(arguments)
                .timeout(Timeout::Answer)
                .output()
                .expect("openssl ran");
            assert!(said.status.success());
        }
    }
    (credentials, public)
}

/// The release VM's build of the fixture's `main` -- in the reference
/// surroundings, naming the stage-3 run [`RUN`] -- the one build a release
/// is signed as: its directory.
fn release_build(fixture: &Project) -> PathBuf {
    let commit = fixture.git(&["rev-parse", "HEAD"]);
    let builds = fixture.path("builds");
    let said = fixture.build("reference", &builds);
    assert_eq!(said.status, Some(0), "{}", said.errors);
    builds.join(commit)
}

/// The fixture's commit given the epoch generator's file with the release
/// set as a root: what a release is signed at.
fn rooted(fixture: &Project) {
    let features = fixture
        .root()
        .join("crates/atomos-epoch/data/resolved-features.tsv");
    fs::create_dir_all(features.parent().expect("a directory")).expect("made");
    fs::write(
        &features,
        "inputs\t0123456789abcdef\nrelease\tserde 1.0.0\tstd\n",
    )
    .expect("written");
    fixture.git(&["add", "--all"]);
    fixture.git(&["commit", "--quiet", "--message", "the release set a root"]);
}

/// The program started in the fixture's repository with `arguments`, its
/// errors a pipe, and left running.
fn started(fixture: &Project, arguments: &[&OsStr]) -> std::process::Child {
    atomos_testkit::run::command(PROGRAM)
        .args(arguments)
        .current_dir(fixture.root())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the program started")
}

/// A program `started` gave, waited for: its status and what it said.
fn finished(mut child: std::process::Child) -> (Option<i32>, String) {
    assert!(atomos_testkit::run::ended(&child, Timeout::Answer).expect("waited"));
    let mut errors = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().expect("its errors"), &mut errors)
        .expect("read");
    (child.wait().expect("its status").code(), errors)
}

/// Whether the process `pid` ended within an answer's patience: it is
/// gone, or dead and not yet reaped by its parent (`Z`, `X`).
fn process_ended(pid: &str) -> bool {
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    loop {
        let state = fs::read_to_string(Path::new("/proc").join(pid).join("stat"))
            .ok()
            .and_then(|stat| {
                stat.rsplit_once(") ")
                    .and_then(|(_, rest)| rest.chars().next())
            });
        if matches!(state, None | Some('Z' | 'X')) {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the process's state read every 20 ms; the event it should wait on instead: its pidfd readable, polled with the remaining bound"
        )]
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Until `path` is there, an answer's patience at most.
fn awaited(path: &Path) {
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while !path.exists() && std::time::Instant::now() < deadline {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the path looked for every 20 ms; the event it should wait on instead: the path made, watched by inotify as atomos_testkit::run::watched waits"
        )]
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn an_attested_release_build_is_signed_by_the_signer_and_verified_by_the_lane() {
    // End to end, as the signing machine runs it: the lane's request of the
    // one build in its own process, the signer in another, the exchange
    // between them.
    let fixture = Project::new("same");
    rooted(&fixture);
    let build = release_build(&fixture);
    let (credentials, keys) = key(&fixture);
    let exchange = fixture.path("exchange");
    fs::create_dir_all(&exchange).expect("made");
    let lane = started(
        &fixture,
        &[
            OsStr::new("__release"),
            OsStr::new("request"),
            OsStr::new("--keys"),
            keys.as_os_str(),
            OsStr::new("main"),
            build.as_os_str(),
            exchange.as_os_str(),
        ],
    );
    awaited(&exchange.join("request"));
    let said = fixture.xtask(
        &[
            OsStr::new("__release"),
            OsStr::new("sign"),
            exchange.as_os_str(),
        ],
        &[("CREDENTIALS_DIRECTORY", credentials.as_os_str())],
    );
    assert_eq!(said.status, Some(0), "{}", said.errors);
    assert!(said.errors.contains("signed"), "{}", said.errors);
    let (status, errors) = finished(lane);
    assert_eq!(status, Some(0), "{errors}");
    assert!(
        errors.contains(&format!("signed: {}", exchange.join("answer").display())),
        "{errors}"
    );
    assert_eq!(
        fs::read(exchange.join("answer/SHA256SUMS")).expect("read"),
        fs::read(build.join("SHA256SUMS")).expect("read")
    );
}

#[test]
fn a_signer_that_cannot_start_openssl_refuses_and_says_so() {
    let fixture = Project::new("same");
    rooted(&fixture);
    let build = release_build(&fixture);
    let (credentials, _) = key(&fixture);
    let exchange = fixture.path("exchange");
    let request = exchange.join("request");
    fs::create_dir_all(request.join("build")).expect("made");
    fs::write(
        request.join("commit"),
        format!("{}\n", fixture.git(&["rev-parse", "HEAD"])),
    )
    .expect("written");
    for name in ["SHA256SUMS", "provenance.json"] {
        fs::copy(build.join(name), request.join("build").join(name)).expect("copied");
    }
    let nothing = fixture.path("nothing");
    fs::create_dir_all(&nothing).expect("made");
    let said = fixture.xtask(
        &[
            OsStr::new("__release"),
            OsStr::new("sign"),
            exchange.as_os_str(),
        ],
        &[
            ("CREDENTIALS_DIRECTORY", credentials.as_os_str()),
            ("PATH", nothing.as_os_str()),
        ],
    );
    assert_eq!(said.status, Some(1));
    assert!(
        said.errors.contains(
            "openssl did not sum a statement: openssl dgst -sha256 -r could not be started"
        ),
        "{}",
        said.errors
    );
    let refused = fs::read_to_string(exchange.join("answer/refused")).expect("the refusal");
    assert!(refused.contains("could not be started"), "{refused}");
    assert!(!exchange.join("answer/SHA256SUMS").exists());
}

/// Verifies: REQ-CI-493.
/// Requirement: `build programs` lists nothing -- the shell's steps read
/// the set the driver writes (the coordinator's ruling, 2026-12-25) -- and
/// a build in a checkout whose release set cannot be read fails, saying
/// so, and builds nothing. Technique: the program on a repository of the
/// test's own, which has no crates. Oracle: the usage, atomos-ci's set.
#[test]
fn the_programs_are_not_listed_and_none_built_where_the_set_cannot_be_read() {
    let fixture = Project::new("same");
    let listed = fixture.xtask(
        &[
            OsStr::new("build"),
            OsStr::new("programs"),
            OsStr::new("--list"),
        ],
        &[],
    );
    assert_eq!(listed.status, Some(3), "{}", listed.errors);
    assert!(listed.output.is_empty(), "{}", listed.output);
    let target = fixture.path("target");
    let said = fixture.xtask(
        &[
            OsStr::new("build"),
            OsStr::new("programs"),
            OsStr::new("--target"),
            target.as_os_str(),
        ],
        &[],
    );
    assert_eq!(said.status, Some(1), "{}", said.errors);
    assert!(
        said.errors.contains("the release set could not be read"),
        "{}",
        said.errors
    );
    assert!(!target.exists(), "nothing built");
}

#[test]
fn a_release_step_whose_places_cannot_be_written_or_found_fails_naming_them() {
    // Partition of the steps' own failures: no repository, a builds
    // directory that cannot be made, an exchange directory that cannot be
    // written, a commit with no lock list.
    let fixture = Project::new("same");
    let elsewhere = fixture.path("elsewhere");
    fs::create_dir_all(&elsewhere).expect("made");
    for arguments in [
        vec![
            "build",
            "release",
            "--tested-by",
            RUN,
            "--into",
            "builds",
            "main",
        ],
        vec!["__release", "request", "main", "build", "exchange"],
        vec!["build", "programs"],
    ] {
        let said = Run::new(PROGRAM)
            .args(&arguments)
            .current_dir(&elsewhere)
            .timeout(Timeout::Answer)
            .output()
            .expect("the program ran");
        assert_eq!(said.status.code(), Some(1), "{arguments:?}");
        assert!(
            String::from_utf8_lossy(&said.stderr).contains("git rev-parse --show-toplevel failed"),
            "{arguments:?}"
        );
    }
    let file = fixture.path("a-file");
    fs::write(&file, "").expect("written");
    let said = fixture.build("reference", &file.join("builds"));
    assert_eq!(said.status, Some(1));
    assert!(
        said.errors.contains(&format!(
            "{} could not be made",
            file.join("builds").display()
        )),
        "{}",
        said.errors
    );

    rooted(&fixture);
    let build = release_build(&fixture);
    let said = fixture.xtask(
        &[
            OsStr::new("__release"),
            OsStr::new("request"),
            OsStr::new("main"),
            build.as_os_str(),
            file.as_os_str(),
        ],
        &[],
    );
    assert_eq!(said.status, Some(1));
    assert!(
        said.errors.contains("could not be written"),
        "{}",
        said.errors
    );

    let exchange = fixture.path("locked");
    fs::create_dir_all(exchange.join("request")).expect("made");
    let mode = |mode: u32| {
        let mut permissions = fs::metadata(&exchange).expect("its mode").permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, mode);
        fs::set_permissions(&exchange, permissions).expect("its mode set");
    };
    mode(0o555);
    let said = fixture.xtask(
        &[
            OsStr::new("__release"),
            OsStr::new("sign"),
            exchange.as_os_str(),
        ],
        &[("CREDENTIALS_DIRECTORY", fixture.path("nothing").as_os_str())],
    );
    mode(0o755);
    assert_eq!(said.status, Some(1));
    assert!(
        said.errors.contains(&format!(
            "{} could not be written",
            exchange.join("signing").display()
        )),
        "{}",
        said.errors
    );

    let lockless = Project::new("lockless");
    let said = lockless.build("reference", &lockless.path("builds"));
    assert_eq!(said.status, Some(1));
    assert!(
        said.errors.contains(&format!(
            "git show {}:Cargo.lock failed: fatal: path 'Cargo.lock' does not exist in",
            lockless.git(&["rev-parse", "HEAD"])
        )),
        "{}",
        said.errors
    );
}

#[test]
fn a_build_s_directory_that_is_not_there_is_refused_as_unread() {
    // The comparison's own failure: one of the two builds' directories
    // holds no list to read.
    let fixture = Project::new("same");
    let build = release_build(&fixture);
    let missing = fixture.path("no-such-build");
    let said = fixture.xtask(
        &[
            OsStr::new("release"),
            OsStr::new("verify"),
            missing.as_os_str(),
            build.as_os_str(),
        ],
        &[],
    );
    assert_eq!(said.status, Some(1));
    assert!(
        said.errors.contains(&format!(
            "{} could not be read",
            missing.join("SHA256SUMS").display()
        )),
        "{}",
        said.errors
    );
}

#[test]
fn a_build_asked_to_end_ends_its_own_build_with_it() {
    // State transition: a signal to the build ends the release's own
    // build and every process of it, and the status is 128 and the signal.
    let fixture = Project::new("slow");
    let commit = fixture.git(&["rev-parse", "HEAD"]);
    let builds = fixture.path("builds");
    let build = started(
        &fixture,
        &[
            OsStr::new("build"),
            OsStr::new("release"),
            OsStr::new("--tested-by"),
            OsStr::new(RUN),
            OsStr::new("--into"),
            builds.as_os_str(),
            OsStr::new("main"),
        ],
    );
    let pids = builds.join(format!("{commit}.work/pids"));
    awaited(&pids);
    let pids = fs::read_to_string(&pids).expect("the build's processes");
    let killed = Run::new("kill")
        .args(["-TERM".to_owned(), build.id().to_string()])
        .timeout(Timeout::Answer)
        .output()
        .expect("kill ran");
    assert!(killed.status.success());
    let (status, errors) = finished(build);
    assert_eq!(status, Some(143), "{errors}");
    assert!(
        errors.contains("the build was asked to end by signal 15, and ended ci/release-package.sh"),
        "{errors}"
    );
    for pid in pids.split_whitespace() {
        assert!(process_ended(pid), "{pid} outlived the build");
    }
    assert!(!builds.join(&commit).exists());
}
