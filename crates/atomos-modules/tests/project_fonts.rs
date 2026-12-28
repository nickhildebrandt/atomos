// SPDX-License-Identifier: Apache-2.0

//! A project's own fonts in its images (D-20261227-1526-29): laid by the
//! block that shows text -- a desktop session's, a kiosk's -- where every
//! program finds them, with the programs that build their cache at the
//! build's end.
//!
//! Built in process against the stand-in image, the font read from the
//! reference project's own (`docs/schema/reference/fonts/`). Whether the
//! programs of a booted machine find it is the claims' to ask
//! (`atomos_config::expectations`).

mod common;

use std::path::{Path, PathBuf};

use atomos_modulekit::build::Build;
use atomos_modulekit::module::Legacy as _;
use atomos_modulekit::rootfs::Owner;
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::Step;

use common::sandboxes::Recording;

/// The reference project, whose font the cases lay.
const REFERENCE: &str = "../../docs/schema/reference";

/// The reference's font, as a configuration beside it names it.
const FILE: &str = "fonts/LiberationMono-Regular.ttf";

/// Where the image holds it.
const LAID: &str = "/usr/share/fonts/project/LiberationMono-Regular.ttf";

/// The reference project's directory, from this crate's.
fn reference() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(REFERENCE)
}

/// The reference's font, byte for byte.
fn program() -> Vec<u8> {
    std::fs::read(reference().join(FILE)).expect("the reference's font")
}

/// A desktop session for Ada, with the fonts `fonts` writes.
fn desktop_laying(fonts: &str) -> String {
    format!(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n{fonts}"
    )
}

/// A kiosk showing a page, with the fonts `fonts` writes.
fn kiosk_laying(fonts: &str) -> String {
    format!(
        "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
         url: https://intranet.example.com/lobby\n{fonts}"
    )
}

/// The block's `fonts` naming `file` with the right `embedding`.
fn fonts(file: &str, embedding: &str) -> String {
    format!("  fonts:\n    - file: {file}\n      licence: OFL-1.1\n      embedding: {embedding}\n")
}

/// `source` built with what it copies read from `sources`, or what the build
/// refused with, said whole.
fn build_refused(source: &str, sources: &Sources) -> String {
    let config = common::alone(source);
    let registry = atomos_modules::registry().expect("it registers");
    let gathered = atomos_engine::plan::Answers::of(
        &config,
        &registry,
        &atomos_modulekit::material::Generated::default(),
    )
    .and_then(|asked| {
        asked
            .gather(&registry, sources, None)
            .map(|auxiliary| (asked, auxiliary))
    });
    let (asked, auxiliary) = match gathered {
        Ok(gathered) => gathered,
        Err(error) => return atomos_error::said(&error),
    };
    let plan = asked.derive(&registry, &auxiliary).expect("a plan");
    let mut image = common::image();
    match atomos_engine::run::run(
        &plan,
        &registry,
        &mut image,
        sources,
        &Recording::default(),
        &atomos_engine::store::Cache::none(),
    ) {
        Ok(_) => panic!("built, where a refusal was due"),
        Err(error) => atomos_error::said(&error),
    }
}

/// The step `source` plans to lay its fonts, if it plans one.
fn font_step(source: &str, sources: &Sources) -> Option<atomos_engine::plan::Planned> {
    let config = common::alone(source);
    let registry = atomos_modules::registry().expect("it registers");
    let asked = atomos_engine::plan::Answers::of(
        &config,
        &registry,
        &atomos_modulekit::material::Generated::default(),
    )
    .expect("its steps");
    let auxiliary = asked
        .gather(&registry, sources, None)
        .expect("what the steps read");
    asked
        .derive(&registry, &auxiliary)
        .expect("a plan")
        .steps
        .into_iter()
        .find(|planned| {
            planned.step.inputs.get("part").map(String::as_str) == Some("project fonts")
        })
}

/// Verifies: REQ-IMAGE-360. Technique: scenario. Oracle: specification.
#[test]
fn a_desktop_session_lays_the_project_s_font_where_every_program_finds_it() {
    let built = common::built_config(
        common::alone(&desktop_laying(&fonts(FILE, "installable"))),
        &Sources::new(reference()),
    );
    let laid = built.image.entry(LAID).expect("the font is laid");
    assert_eq!((laid.mode, laid.owner), (0o644, Owner::ROOT));
    assert_eq!(built.image.read(LAID), Some(program().as_slice()));
    let directory = built
        .image
        .entry(atomos_config::schema::fonts::DIRECTORY)
        .expect("their directory");
    assert_eq!((directory.mode, directory.owner), (0o755, Owner::ROOT));
    // fontconfig's programs, whose fc-cache builds the cache last.
    assert!(built.installs(atomos_modules::project_fonts::PACKAGE));
    assert_eq!(built.writers_of(LAID.trim_start_matches('/')), ["desktop"]);
}

/// Verifies: REQ-IMAGE-360. Technique: scenario. Oracle: specification.
#[test]
fn a_kiosk_lays_the_project_s_font_its_page_is_drawn_with() {
    let built = common::built_config(
        common::alone(&kiosk_laying(&fonts(FILE, "installable"))),
        &Sources::new(reference()),
    );
    assert_eq!(built.image.read(LAID), Some(program().as_slice()));
    assert!(built.installs(atomos_modules::project_fonts::PACKAGE));
    assert_eq!(built.writers_of(LAID.trim_start_matches('/')), ["kiosk"]);
}

/// Verifies: REQ-IMAGE-360. Technique: partition. Oracle: specification.
#[test]
fn a_block_without_fonts_plans_no_step_to_lay_them() {
    let nothing = common::nothing_to_read();
    assert!(font_step(&desktop_laying(""), &nothing).is_none());
    assert!(font_step(&kiosk_laying(""), &nothing).is_none());
    assert!(font_step("", &nothing).is_none());
    let built = common::built_config(common::alone(&desktop_laying("")), &nothing);
    assert!(!built.image.exists(atomos_config::schema::fonts::DIRECTORY));
}

/// Verifies: REQ-IMAGE-360. Technique: partition, metamorphic. Oracle: specification.
#[test]
fn the_step_names_each_font_its_right_and_reads_its_bytes() {
    let planned = font_step(
        &desktop_laying(&fonts(FILE, "installable")),
        &Sources::new(reference()),
    )
    .expect("the step");
    assert_eq!(planned.module, atomos_modules::desktop::ID);
    assert_eq!(
        planned.step.summary,
        "Lay the project's fonts: LiberationMono-Regular.ttf"
    );
    let inputs = &planned.step.inputs;
    assert_eq!(
        inputs
            .get("font LiberationMono-Regular.ttf")
            .map(String::as_str),
        Some(FILE)
    );
    assert_eq!(
        inputs
            .get("embedding LiberationMono-Regular.ttf")
            .map(String::as_str),
        Some("installable")
    );
    assert_eq!(
        planned
            .step
            .declared
            .as_ref()
            .map(|declared| declared.field.as_str()),
        Some("desktop.fonts")
    );
    // Another font under the same name is another step: its bytes are in
    // the key.
    let space = common::directory("project-fonts-key");
    std::fs::create_dir(space.path().join("fonts")).expect("a directory");
    let mut changed = program();
    changed.push(0);
    std::fs::write(space.path().join(FILE), changed).expect("written");
    let other = font_step(
        &desktop_laying(&fonts(FILE, "installable")),
        &Sources::new(space.path()),
    )
    .expect("the step");
    assert_ne!(planned.own, other.own);
    assert_eq!(planned.step.inputs, other.step.inputs);
}

/// Verifies: REQ-IMAGE-360. Technique: partition. Oracle: reference (the font's own
/// `OS/2` table states installable embedding).
#[test]
fn a_font_that_states_another_right_than_its_entry_is_refused() {
    let said = build_refused(
        &desktop_laying(&fonts(FILE, "restricted")),
        &Sources::new(reference()),
    );
    assert!(
        said.contains(
            "the font fonts/LiberationMono-Regular.ttf cannot be laid as its entry names it"
        ),
        "{said}"
    );
    assert!(
        said.contains("states the embedding right installable in its OS/2 table"),
        "{said}"
    );
}

/// Verifies: REQ-IMAGE-360. Technique: partition. Oracle: specification.
#[test]
fn a_font_that_is_no_font_a_link_a_directory_or_missing_is_refused() {
    let space = common::directory("project-fonts-refused");
    std::fs::write(space.path().join("notes.ttf"), "a text, which is no font").expect("written");
    std::fs::write(space.path().join("real.ttf"), program()).expect("written");
    std::os::unix::fs::symlink("real.ttf", space.path().join("linked.ttf")).expect("a link");
    std::fs::create_dir(space.path().join("folder.ttf")).expect("a directory");
    let sources = Sources::new(space.path());
    for (file, says) in [
        (
            "notes.ttf",
            "is no TrueType or OpenType font or collection the font reader reads",
        ),
        (
            "linked.ttf",
            "the font linked.ttf is not a file: a font is laid from the file itself, never \
             through a link or from a directory",
        ),
        (
            "folder.ttf",
            "the font folder.ttf is not a file: a font is laid from the file itself",
        ),
        ("missing.ttf", "No such file or directory"),
    ] {
        let said = build_refused(&kiosk_laying(&fonts(file, "installable")), &sources);
        assert!(said.contains(says), "{file}: {said}");
    }
}

/// Verifies: REQ-IMAGE-360. Technique: fault-injection. Oracle: specification.
#[test]
fn a_step_naming_a_font_without_its_right_is_refused_rather_than_guessed_at() {
    let sandbox = Recording::default();
    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new(reference()),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };
    let step = Step::new(
        atomos_modules::desktop::ID,
        "lay a font",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("part", "project fonts")
    .with("font LiberationMono-Regular.ttf", FILE);
    let Err(error) = atomos_modules::desktop::Desktop.run(&step, &mut build) else {
        panic!("a step without the font's right should be refused");
    };
    let said = atomos_error::said(&error);
    assert!(
        said.contains("naming the font LiberationMono-Regular.ttf without its embedding right"),
        "{said}"
    );
    assert!(sandbox.commands().is_empty(), "nothing ran: {said}");
}

/// The planned step that lays the reference's font, run by the desktop
/// module on `image` with `sources`: what it refused with, said whole.
fn run_refused(image: &mut atomos_modulekit::rootfs::Rootfs, sources: &Sources) -> String {
    let planned = font_step(
        &desktop_laying(&fonts(FILE, "installable")),
        &Sources::new(reference()),
    )
    .expect("the step");
    let sandbox = Recording::default();
    let mut build = Build {
        image,
        sources,
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };
    match atomos_modules::desktop::Desktop.run(&planned.step, &mut build) {
        Ok(()) => panic!("laid, where a refusal was due"),
        Err(error) => atomos_error::said(&error),
    }
}

/// Verifies: REQ-IMAGE-360. Technique: fault-injection. Oracle:
/// specification.
#[test]
fn a_font_the_step_cannot_read_or_lay_is_refused_naming_the_place() {
    // The directory's place taken by a file.
    let mut taken = common::image();
    taken
        .write(atomos_config::schema::fonts::DIRECTORY, b"a file", 0o644)
        .expect("written");
    let said = run_refused(&mut taken, &Sources::new(reference()));
    assert!(said.contains("making /usr/share/fonts/project"), "{said}");
    // The font's place taken by a directory.
    let mut occupied = common::image();
    occupied.directory(LAID, 0o755, Owner::ROOT).expect("made");
    let said = run_refused(&mut occupied, &Sources::new(reference()));
    assert!(said.contains(&format!("laying {LAID}")), "{said}");
    // The project's file gone between the plan and the run.
    let empty = common::directory("project-fonts-gone");
    let said = run_refused(&mut common::image(), &Sources::new(empty.path()));
    assert!(
        said.contains("reading fonts/LiberationMono-Regular.ttf"),
        "{said}"
    );
}
