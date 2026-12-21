// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask` as a person runs it: the program, its exit status and what
//! it says.

use std::path::Path;

use atomos_testkit::run::Run;

/// The program cargo built for these tests.
const XTASK: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The manual's sources, which no build may empty.
const MANUAL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../manual");

#[test]
fn the_manual_is_built_where_asked_from_the_working_directory() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let program = laid_out(directory.path());
    let ran = Run::new(&program)
        .args(["manual", "build", "--into", "html"])
        .env_remove("CARGO_TARGET_DIR")
        .current_dir(directory.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(directory.path().join("html/index.html").is_file());
}

#[test]
fn the_manual_is_never_built_over_its_own_sources() {
    // From the manual's directory: above it, it, in it, and a directory in
    // it a build would make.
    for into in ["..", ".", "src", "out"] {
        let ran = Run::new(XTASK)
            .args(["manual", "build", "--into", into])
            .current_dir(MANUAL)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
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
/// of the test's own -- `<target>/debug/atomos-xtask` beside cargo's lock
/// -- and no `CACHEDIR.TAG` anywhere, as in a target directory that
/// was there before cargo first built into it; with a drawing of each of
/// the manual's diagrams where `ci/manual-diagrams.sh` would have rendered
/// it, as a test runs no Graphviz.
fn laid_out(directory: &Path) -> std::path::PathBuf {
    let program = directory.join("target/debug/atomos-xtask");
    std::fs::create_dir_all(program.parent().expect("its directory")).expect("made");
    std::fs::hard_link(XTASK, &program).expect("linked");
    std::fs::write(program.with_file_name(".cargo-lock"), "").expect("written");
    let rendered = directory.join("target/manual/diagrams");
    std::fs::create_dir_all(&rendered).expect("made");
    // Named as ci/manual-diagrams.sh names it: by the recipe's SHA-256, a
    // line feed and the source.
    let recipe = std::fs::read(Path::new(MANUAL).join("diagrams.recipe")).expect("the recipe");
    let recipe = hex::encode(atomos_cryptography::digest::sha256(&recipe));
    for entry in std::fs::read_dir(Path::new(MANUAL).join("diagrams")).expect("listed") {
        let mut keyed = format!("{recipe}\n").into_bytes();
        keyed.extend(std::fs::read(entry.expect("listed").path()).expect("read"));
        let digest = hex::encode(atomos_cryptography::digest::sha256(&keyed));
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
        .args(["manual", "build"])
        .env_remove("CARGO_TARGET_DIR")
        .current_dir(directory.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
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
        .args(["manual", "build", "--into", "mine"])
        .env_remove("CARGO_TARGET_DIR")
        .current_dir(directory.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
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
        .args(["manual", "build"])
        .env("CARGO_TARGET_DIR", "mine")
        .current_dir(directory.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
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

/// The test archive's package of a file, laid out alone.
const GREETING: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/archive/pool/main/g/greeting/greeting_2.0-1_amd64.deb"
);

#[test]
fn the_oracles_are_laid_out_from_the_network_and_the_path_said() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let pool = directory.path().join("pool");
    std::fs::create_dir(&pool).expect("made");
    let deb = std::fs::read(GREETING).expect("the test archive's package");
    std::fs::write(pool.join("greeting.deb"), &deb).expect("written");
    let server = atomos_testkit::served::Served::start(&pool);
    // The server is this machine's mirror of Debian's archive, the only
    // place a package is asked (decision 0155).
    let mirror = format!("debian=http://{}", server.address());
    let at = |name: &str| format!("debian/{name}");
    let pinned = |path: String| atomos_engine::lock::Pinned {
        name: "greeting".to_owned(),
        version: "2.0-1".to_owned(),
        architecture: "amd64".to_owned(),
        sha256: hex::encode(atomos_cryptography::digest::sha256(&deb)),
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
    let lay = |lock: &Path, mirror: &str| {
        Run::new(XTASK)
            .env("ATOMOS_MIRROR", mirror)
            .args([
                "oracles".as_ref(),
                "lay".as_ref(),
                "--lock".as_ref(),
                lock.as_os_str(),
            ])
            .args(["--into".as_ref(), directory.path().join("laid").as_os_str()])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
    };

    let ran = lay(&listed("served.lock", at("greeting.deb")), &mirror);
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
    let ran = lay(&listed("gone.lock", at("gone.deb")), &mirror);
    assert_eq!(ran.status.code(), Some(1));
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(
        said.contains("greeting 2.0-1, at debian/gone.deb: ")
            && said.contains("snapshot.debian.org"),
        "{said}"
    );

    // A mirror the machine names that does not read is refused, by the
    // variable's name, before anything is asked.
    let ran = lay(
        &listed("named.lock", at("greeting.deb")),
        "debian=ftp://mirror",
    );
    assert_eq!(ran.status.code(), Some(1));
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(
        said.contains("ATOMOS_MIRROR: `ftp://mirror` is no mirror's address"),
        "{said}"
    );
    assert_eq!(server.fetched("greeting.deb"), 1, "nothing asked again");
}
