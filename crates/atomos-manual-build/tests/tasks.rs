// SPDX-License-Identifier: Apache-2.0

//! The manual's, the oracles' and the template engine's program as `cargo
//! xtask` and the bench run it: the program, its exit status and what it
//! says -- its command line read by the tree of `cargo xtask`, which
//! declares its commands beside the driver's own.

use std::path::Path;

use atomos_testkit::run::Run;

/// The program cargo built for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-manual-build");

/// The manual's sources, which no build may empty.
const MANUAL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../manual");

/// Verifies: REQ-DOCS-271. Technique: scenario (the manual built where
/// asked, from the working directory, as `cargo xtask build manual` builds it;
/// its first tutorial's page read as its reader's browser shows it).
/// Oracle: the built pages, and the golden
/// [`first_tutorial_s_validate_transcripts`] holds them to.
#[test]
fn the_manual_is_built_where_asked_and_shows_its_transcripts_as_the_terminal_showed_them() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let program = laid_out(directory.path());
    let ran = Run::new(&program)
        .args(["build", "manual", "--into", "html"])
        .env_remove("CARGO_TARGET_DIR")
        .current_dir(directory.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(directory.path().join("html/index.html").is_file());
    first_tutorial_s_validate_transcripts(&directory.path().join("html"));
}

#[test]
fn the_manual_is_never_built_over_its_own_sources() {
    // From the manual's directory: above it, it, in it, and a directory in
    // it a build would make.
    for into in ["..", ".", "src", "out"] {
        let ran = Run::new(PROGRAM)
            .args(["build", "manual", "--into", into])
            .current_dir(MANUAL)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(ran.status.code(), Some(1), "{into}");
        let said = String::from_utf8_lossy(&ran.stderr);
        assert!(
            said.contains(&format!("the manual is not built into {into}: ")),
            "{into}: {said}"
        );
    }
    let sources = Path::new(MANUAL);
    assert!(sources.join("book.toml").is_file(), "nothing was emptied");
    assert!(
        sources.join("src/SUMMARY.md").is_file(),
        "nothing was emptied"
    );
    assert!(!sources.join("out").exists(), "nothing was written");
}

/// The program, where cargo would have laid it out in a target directory
/// of the test's own -- `<target>/debug/atomos-manual-build` beside cargo's lock
/// -- and no `CACHEDIR.TAG` anywhere, as in a target directory that
/// was there before cargo first built into it; with a drawing of each of
/// the manual's diagrams where `ci/manual-diagrams.sh` would have rendered
/// it, as a test runs no Graphviz.
fn laid_out(directory: &Path) -> std::path::PathBuf {
    let program = directory.join("target/debug/atomos-manual-build");
    std::fs::create_dir_all(program.parent().expect("its directory")).expect("made");
    atomos_testkit::links::hard(PROGRAM, &program).expect("linked");
    std::fs::write(program.with_file_name(".cargo-lock"), "").expect("written");
    let rendered = directory.join("target/manual/diagrams");
    std::fs::create_dir_all(&rendered).expect("made");
    // Named as ci/manual-diagrams.sh names it: by the recipe's SHA-256, a
    // line feed and the source.
    let recipe = std::fs::read(Path::new(MANUAL).join("diagrams.recipe")).expect("the recipe");
    let recipe = atomos_hexadecimal::encode(atomos_cryptography::digest::shared(
        atomos_cryptography::digest::Shared::ManualDiagram,
        &recipe,
    ));
    for entry in std::fs::read_dir(Path::new(MANUAL).join("diagrams")).expect("listed") {
        let mut keyed = format!("{recipe}\n").into_bytes();
        keyed.extend(std::fs::read(entry.expect("listed").path()).expect("read"));
        let digest = atomos_hexadecimal::encode(atomos_cryptography::digest::shared(
            atomos_cryptography::digest::Shared::ManualDiagram,
            &keyed,
        ));
        std::fs::write(rendered.join(format!("{digest}.svg")), DRAWING).expect("written");
    }
    program
}

/// A drawing as Graphviz renders one: its caption, and a node.
const DRAWING: &str = "<svg width=\"62pt\" height=\"44pt\" viewBox=\"0.00 0.00 62.00 44.00\">\
    <g id=\"graph0\" class=\"graph\"><title>A drawing</title><g id=\"node1\" \
    class=\"node\"><title>a</title><polygon fill=\"none\" stroke=\"black\" \
    points=\"54,-36 0,-36 0,0 54,0 54,-36\"/><text x=\"27\" y=\"-13.8\">a</text></g></g></svg>";

#[test]
fn the_manual_is_built_into_a_target_directory_without_a_tag() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let program = laid_out(directory.path());
    let ran = Run::new(&program)
        .args(["build", "manual"])
        .env_remove("CARGO_TARGET_DIR")
        .current_dir(directory.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let target = directory.path().join("target");
    assert!(target.join("manual/html/index.html").is_file());
    assert!(!target.join("CACHEDIR.TAG").exists(), "no tag was needed");
}

#[test]
fn nothing_is_emptied_outside_the_target_directory_cargo_states() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let program = laid_out(directory.path());
    let mine = directory.path().join("mine");
    std::fs::create_dir(&mine).expect("made");
    std::fs::write(mine.join("notes.txt"), "mine").expect("written");
    let ran = Run::new(&program)
        .args(["build", "manual", "--into", "mine"])
        .env_remove("CARGO_TARGET_DIR")
        .current_dir(directory.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(ran.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&ran.stderr).contains("the manual is not built into mine: "),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(mine.join("notes.txt").is_file(), "nothing was emptied");

    // A program not in the target directory CARGO_TARGET_DIR names builds
    // nothing anywhere.
    let ran = Run::new(&program)
        .args(["build", "manual"])
        .env("CARGO_TARGET_DIR", "mine")
        .current_dir(directory.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(ran.status.code(), Some(1));
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(
        said.contains("it is not in mine, the target directory CARGO_TARGET_DIR names"),
        "{said}"
    );
    assert!(!mine.join("manual").exists(), "nothing was built");
    assert!(
        !directory.path().join("target/manual/html").exists(),
        "nothing was built"
    );
}

/// What every `<pre>` of the page `html` holds, as a reader's browser
/// shows it: its characters, their references decoded, its tags gone.
fn preformatted(html: &str) -> Vec<String> {
    use std::cell::RefCell;

    use html5ever::tendril::StrTendril;
    use html5ever::tokenizer::{
        BufferQueue, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
    };

    /// The blocks read so far, and whether the tokenizer is in one.
    #[derive(Default)]
    struct Blocks {
        /// What each `<pre>` held, in the page's order.
        found: RefCell<Vec<String>>,
        /// Whether the characters handed over are a `<pre>`'s.
        inside: RefCell<bool>,
    }

    impl TokenSink for Blocks {
        type Handle = ();

        fn process_token(&self, token: Token, _: u64) -> TokenSinkResult<()> {
            match token {
                Token::TagToken(Tag { kind, name, .. }) if &*name == "pre" => {
                    let opened = kind == TagKind::StartTag;
                    if opened {
                        self.found.borrow_mut().push(String::new());
                    }
                    *self.inside.borrow_mut() = opened;
                }
                Token::CharacterTokens(text) if *self.inside.borrow() => {
                    if let Some(block) = self.found.borrow_mut().last_mut() {
                        block.push_str(&text);
                    }
                }
                _ => {}
            }
            TokenSinkResult::Continue
        }
    }

    let tokenizer = Tokenizer::new(Blocks::default(), TokenizerOpts::default());
    let queue = BufferQueue::default();
    queue.push_back(StrTendril::from(html));
    let _ = tokenizer.feed(&queue);
    tokenizer.end();
    tokenizer.sink.found.take()
}

/// The built manual in `html`: its first tutorial's `validate`
/// transcripts as its reader's browser shows them, held to their golden,
/// blessed with `ATOMOS_BLESS=1` and read as a person reads it: the
/// transcripts' notation -- `? failed`, `[..]`, a step's time -- nowhere,
/// the terminal's lines as it showed them.
fn first_tutorial_s_validate_transcripts(html: &Path) {
    let page = std::fs::read_to_string(html.join("get-started/first-image.html"))
        .expect("the first tutorial's page is built");
    let shown: Vec<String> = preformatted(&page)
        .into_iter()
        .filter(|block| block.starts_with("$ atomos validate\n"))
        .collect();
    assert_eq!(shown.len(), 2, "the valid run and the refused one");
    atomos_testkit::golden::held(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/golden/transcripts/first-image-validate.txt"
        ),
        shown.join("\n"),
    );
}

/// The test archive's package of a file, laid out alone.
const GREETING: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/archive/pool/main/g/greeting/greeting_2.0-1_amd64.deb"
);

#[test]
fn the_oracles_are_laid_out_from_the_machine_s_mirror_and_the_path_said() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let pool = directory.path().join("pool");
    std::fs::create_dir(&pool).expect("made");
    let deb = std::fs::read(GREETING).expect("the test archive's package");
    std::fs::write(pool.join("greeting.deb"), &deb).expect("written");
    let server = atomos_testkit::served::Served::start(&pool);
    // The served pool is the build machine's mirror of Debian's archive.
    let mirror = format!("debian=http://{}", server.address());
    let at = |name: &str| format!("debian/{name}");
    let pinned = |path: String| atomos_engine::lock::Pinned {
        name: "greeting".to_owned(),
        version: "2.0-1".to_owned(),
        architecture: "amd64".to_owned(),
        sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(&deb)),
        size: u64::try_from(deb.len()).expect("a size"),
        path,
        images: ["oracles".to_owned()].into(),
    };
    let listed = |name: &str, path: String| {
        let lock = directory.path().join(name);
        let text = atomos_engine::lock::Lock::of(Vec::new(), vec![pinned(path)]).text();
        std::fs::write(&lock, text).expect("written");
        lock
    };
    let lay = |lock: &Path| {
        Run::new(PROGRAM)
            .env(atomos_engine::mirror::race::VARIABLE, &mirror)
            .args([
                "build".as_ref(),
                "oracles".as_ref(),
                "--lock".as_ref(),
                lock.as_os_str(),
            ])
            .args(["--into".as_ref(), directory.path().join("laid").as_os_str()])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };

    let ran = lay(&listed("served.lock", at("greeting.deb")));
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let laid = String::from_utf8_lossy(&ran.stdout).trim().to_owned();
    assert!(
        Path::new(&laid).join("usr/share/greeting/hello").is_file(),
        "{laid}"
    );
    assert_eq!(server.fetched("greeting.deb"), 1);

    // A package the network does not have, nor snapshot.debian.org for a
    // list that names no state of Debian's archive.
    let ran = lay(&listed("gone.lock", at("gone.deb")));
    assert_eq!(ran.status.code(), Some(1));
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(
        said.contains("greeting 2.0-1, at ") && said.contains("snapshot.debian.org"),
        "{said}"
    );
}

/// Verifies: REQ-CI-15. Technique: error guessing -- a manifest of Rust's
/// as its project signed it, the same with one byte changed under its
/// signature, and a signature not there. Oracle: specification -- decision
/// 0045, Q-283: the task believes a release only as the Rust project signs
/// it, says it as one line of JSON, and says why not, with the program's
/// exit status 1. The release key pinned has no expiry, so the manifest of
/// 2026-11-27 is believed at any moment after it.
#[test]
fn a_release_of_rust_is_refused_by_the_task_unless_its_project_signed_it() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rust");
    let signature = fixtures.join("channel-rust-1.100.1.toml.asc");
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let changed = directory.path().join("channel-rust-1.100.1.toml");
    let mut bytes = std::fs::read(fixtures.join("channel-rust-1.100.1.toml")).expect("the fixture");
    let at = bytes.len() / 2;
    bytes[at] ^= 1;
    std::fs::write(&changed, bytes).expect("written");
    let verify = |manifest: &Path, signature: &Path| {
        Run::new(PROGRAM)
            .args([
                "rust-release".as_ref(),
                "verify".as_ref(),
                "--signature".as_ref(),
                signature.as_os_str(),
                manifest.as_os_str(),
            ])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let ran = verify(&fixtures.join("channel-rust-1.100.1.toml"), &signature);
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(said.lines().count(), 1, "{said}");
    assert!(
        said.contains("\"version\":\"1.100.1\"")
            && said.contains(
                "\"digest\":\"5b7037aed7436905b9c8ebc5af92554df9e045408a294a8f08f216ff7687d273\""
            ),
        "{said}"
    );
    let ran = verify(&changed, &signature);
    assert_eq!(ran.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "");
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(
        said.contains(&format!(
            "{} is not a release of Rust's as its project signs one: ",
            changed.display()
        )),
        "{said}"
    );
    let absent = directory.path().join("absent.asc");
    let ran = verify(&fixtures.join("channel-rust-1.100.1.toml"), &absent);
    assert_eq!(ran.status.code(), Some(1));
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(
        said.contains(&format!("{} could not be read", absent.display())),
        "{said}"
    );
}

/// Verifies: CLI-001, CLI-006. Technique: partition, the help of the
/// root, of a noun and of a verb, and the version. Oracle: specification
/// (decision 0285: the help written from the one tree, on standard output,
/// exit 0; decision 0068: the version said as every program says it, the
/// statement in brackets after the name and the version).
#[test]
fn the_help_and_the_version_are_the_tree_s_of_cargo_xtask() {
    let said = |words: &[&str]| {
        let ran = Run::new(PROGRAM)
            .args(words)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(ran.status.code(), Some(0), "{words:?}");
        String::from_utf8_lossy(&ran.stdout).into_owned()
    };
    let root = said(&["--help"]);
    assert!(root.contains("cargo xtask"), "{root}");
    assert!(root.contains("manual"), "{root}");
    let verify = said(&["validate", "manual", "--help"]);
    assert!(verify.contains("--pages"), "{verify}");
    let site = said(&["site", "--help"]);
    assert!(site.contains("update"), "{site}");
    let version = said(&["--version"]);
    assert!(
        version.starts_with(&format!("cargo xtask {} (", env!("CARGO_PKG_VERSION")))
            && version.ends_with(")\n"),
        "{version}"
    );
}

/// Verifies: CLI-001, CLI-041, decision 0082. Technique: partition, a
/// former spelling, a flag of no command, a command of the driver's own and
/// `--json`. Oracle: specification (a refusal exits with the usage status 3,
/// a former spelling refused as any unknown word and nothing warned of as
/// former; the driver's own command is refused, exit 1, said; `--json`,
/// which no task answers yet, fails with 1, as cargo xtask's commands do).
#[test]
fn a_command_line_this_program_does_not_run_is_refused_and_said() {
    let ran = |words: &[&str]| {
        Run::new(PROGRAM)
            .args(words)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let former = ran(&["manual", "check"]);
    assert_eq!(former.status.code(), Some(3));
    let said = String::from_utf8_lossy(&former.stderr);
    assert!(
        said.starts_with("cargo xtask: unknown command 'check'"),
        "{said}"
    );
    assert!(!said.contains("decision 0082"), "{said}");
    let unknown = ran(&["build", "manual", "--nowhere"]);
    assert_eq!(unknown.status.code(), Some(3));
    let own = ran(&["stage", "list"]);
    assert_eq!(own.status.code(), Some(1));
    let said = String::from_utf8_lossy(&own.stderr);
    assert!(
        said.contains("cargo xtask stage list is a command of the CI's driver"),
        "{said}"
    );
    let json = ran(&["--json", "build", "manual"]);
    assert_eq!(json.status.code(), Some(1));
}

#[test]
fn a_laid_sysroot_is_left_as_it_is_and_a_stale_one_needs_a_store_to_be_laid() {
    // Requirement: a laid sysroot is not laid again, and asks for no store;
    // a sysroot to lay is refused where no store is named (zfssysroot, items
    // 1 and 3). Technique: the program run with the sysroot cargo names
    // (laid by the CI's driver), with no variable saying where a store is;
    // then with an empty sysroot of the test's own, and none named. Oracle:
    // the exit status and what is said.
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let said = |ran: &std::process::Output| String::from_utf8_lossy(&ran.stderr).into_owned();
    let laying = || {
        Run::new(PROGRAM)
            .args(["build", "sysroot"])
            .current_dir(MANUAL)
            .env_remove("HOME")
            .env_remove("XDG_CACHE_HOME")
    };
    let ran = laying()
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(ran.status.success(), "{}", said(&ran));
    assert!(
        said(&ran).contains("is every component's pin"),
        "{}",
        said(&ran)
    );

    let ran = laying()
        .env(atomos_sysroot::VARIABLE, directory.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(ran.status.code(), Some(1));
    assert!(
        said(&ran).contains("laying openzfs: ")
            && said(&ran).contains("neither XDG_CACHE_HOME nor HOME says where"),
        "{}",
        said(&ran)
    );

    let ran = laying()
        .env_remove(atomos_sysroot::VARIABLE)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(ran.status.code(), Some(1));
    assert!(
        said(&ran).contains("ATOMOS_SYSROOT is not set"),
        "{}",
        said(&ran)
    );
}

#[test]
fn the_inside_of_a_sandbox_takes_nothing_but_its_marks() {
    // Requirement: the hidden task is the engine's sandbox, as `atomos
    // build`'s (§14). Technique: a command line no sandbox gives. Oracle:
    // the engine's refusal.
    let ran = Run::new(PROGRAM)
        .args(["__sandbox", "/nonexistent", "make"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(ran.status.code(), Some(1));
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(
        said.contains("inside the build sandbox") && said.contains("nothing but its marks"),
        "{said}"
    );
}

/// Technique: the program run as the bench runs it, each template once and
/// twice. Oracle: the task's own contract -- the same bytes every
/// rendering, said on one line, exit status 0; a template it has not, a
/// usage error.
#[test]
fn the_engine_s_pinned_templates_are_rendered_as_often_as_asked() {
    let render = |template: &str, times: &str| {
        Run::new(PROGRAM)
            .args([
                "__engine",
                "render",
                "--template",
                template,
                "--times",
                times,
            ])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    for template in ["firewall", "networkmanager", "site-page"] {
        let once = render(template, "1");
        let twice = render(template, "2");
        assert!(
            once.status.success() && twice.status.success(),
            "{}",
            String::from_utf8_lossy(&once.stderr)
        );
        let once = String::from_utf8_lossy(&once.stdout);
        let twice = String::from_utf8_lossy(&twice.stdout);
        assert!(once.starts_with("1 rendering(s), "), "{once}");
        assert_eq!(
            once.replacen("1 rendering(s)", "2 rendering(s)", 1),
            twice,
            "{template}"
        );
    }
    assert_eq!(render("validate", "1").status.code(), Some(3));
}
