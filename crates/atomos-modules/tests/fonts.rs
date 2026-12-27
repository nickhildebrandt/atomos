// SPDX-License-Identifier: Apache-2.0

//! The faces every script of the translations and the web needs, and colour
//! emoji, wherever a screen shows a person's text (the owner, 2026-12-26
//! 17:02; the fonts module): what is laid and what its steps download, run
//! against an in-memory image with a stand-in for the sandbox, which hands
//! each download its name's bytes. That the engine holds each download to
//! the release its module pins is the engine's (`tests/download.rs`); that
//! every catalogue is drawn with no glyph missing is the desktop's QEMU
//! test's, on the image's own fontconfig.

mod common;

use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::download::Downloads;
use atomos_modulekit::facility::Facility;
use atomos_modulekit::packages::Packages;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
use atomos_modules::fonts::{COPYRIGHT, FACES, LICENCE, LICENCE_TEXT, ORDER, copyright, order};

use common::sandboxes::{OFL, Recording, face};

/// A person, and a desktop session for her.
const DESKTOP: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
                       desktop:\n  users: [ada]\n";

/// A kiosk showing a page, on the graphical display it has by default.
const KIOSK: &str = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
                     url: https://intranet.example.com/lobby\n";

/// A kiosk drawing a program on the console.
const CONSOLE_KIOSK: &str = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
                             command: [/usr/bin/top]\n  display: text\n";

/// The fonts module's steps for the machine, each with the field it says
/// asked for it.
fn fonts_steps(source: &str) -> Vec<(String, Vec<String>)> {
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&common::on("", source), &registry, &Auxiliary::new()).expect("a plan");
    plan.steps
        .into_iter()
        .filter(|planned| planned.module == atomos_modules::fonts::ID)
        .map(|planned| {
            let declared = planned
                .step
                .declared
                .as_ref()
                .map_or_else(String::new, |declared| declared.field.clone());
            let downloads = planned
                .step
                .downloads
                .iter()
                .map(|download| download.wanted.name.to_owned())
                .collect();
            (declared, downloads)
        })
        .collect()
}

/// Every download the step asks for: the licence's, then every face's.
fn every_download() -> Vec<String> {
    std::iter::once(LICENCE_TEXT.name)
        .chain(FACES.iter().map(|face| face.download.name))
        .map(str::to_owned)
        .collect()
}

/// Verifies: R9.7. Technique: scenario. Oracle: specification.
///
/// A desktop session's image carries every face, its licence and its
/// order (the owner, 2026-12-26 17:02: the faces are part of the desktop's
/// image).
#[test]
fn a_desktop_lays_every_face_its_licence_and_its_order() {
    assert_eq!(
        fonts_steps(DESKTOP),
        [("desktop".to_owned(), every_download())]
    );
    let image = common::build(DESKTOP, &Recording::default());
    for laid in FACES {
        assert_eq!(
            image.read(&laid.path()),
            Some(face(laid.download.name).as_slice()),
            "{} is its download, laid as it came",
            laid.path()
        );
    }
    assert_eq!(image.read(LICENCE), Some(OFL));
    assert_eq!(
        image.read(COPYRIGHT).map(<[u8]>::to_vec),
        Some(copyright().into_bytes())
    );
    assert_eq!(
        image.read(ORDER).map(<[u8]>::to_vec),
        Some(order().into_bytes())
    );
}

/// Verifies: R9.7. Technique: scenario. Oracle: specification.
///
/// A kiosk on its graphical display shows a page or a program: its screen
/// shows a person's text as a desktop's does (web pages show such text
/// too).
#[test]
fn a_kiosk_on_a_screen_lays_them_as_a_desktop_does() {
    assert_eq!(fonts_steps(KIOSK), [("kiosk".to_owned(), every_download())]);
    let image = common::build(KIOSK, &Recording::default());
    for laid in FACES {
        assert_eq!(
            image.read(&laid.path()),
            Some(face(laid.download.name).as_slice())
        );
    }
}

/// Verifies: R9.7. Technique: partition. Oracle: specification.
///
/// Where nothing is shown on a screen -- a machine with no session, a kiosk
/// drawing on the console -- the module has no step: no image without a
/// screen carries the faces.
#[test]
fn a_machine_without_a_screen_has_no_step_of_the_fonts_module() {
    assert_eq!(fonts_steps(""), []);
    assert_eq!(fonts_steps(CONSOLE_KIOSK), []);
}

/// A sandbox as a test's build has, whose downloads refuse the licence's
/// text and hand every other.
struct WithoutTheLicence;

impl Downloads for WithoutTheLicence {
    fn downloaded(&self, name: &str) -> Result<Vec<u8>, Refusal> {
        if name == LICENCE_TEXT.name {
            return Err(Refusal(format!("{name} is not to be had")));
        }
        common::sandboxes::Months.downloaded(name)
    }
}

impl Sandbox for WithoutTheLicence {
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        common::installed_into(image, &common::sandboxes::handed(grant.commands()));
        Ok(())
    }

    fn facility(&self) -> Option<&dyn Facility> {
        Some(&common::sandboxes::StandIn)
    }

    fn packages(&self) -> Option<&dyn Packages> {
        Some(&common::sandboxes::Chooses)
    }

    fn downloads(&self) -> Option<&dyn Downloads> {
        Some(self)
    }
}

/// Verifies: R9.7. Technique: fault-injection. Oracle: specification.
///
/// A download refused -- the licence's text -- ends the step naming it,
/// and a face that cannot be laid -- a directory where its file goes --
/// ends it naming the face's path: an image never carries a face without
/// its licence, nor a set short of a face.
#[test]
fn a_download_refused_or_a_face_not_laid_ends_the_step_saying_which() {
    let config = common::alone(DESKTOP);
    let why = common::try_build_into(&mut common::image(), &config, &WithoutTheLicence)
        .expect_err("no build without the licence");
    assert!(why.contains(LICENCE_TEXT.name), "{why}");
    let blocked = FACES[0].path();
    let mut image = common::image();
    image
        .write(&format!("{blocked}/in-the-way"), b"in the way", 0o644)
        .expect("a directory in the way");
    let why = common::try_build_into(&mut image, &config, &common::sandboxes::Nothing)
        .expect_err("nothing is laid over a directory");
    assert!(why.contains(&blocked), "{why}");
}
