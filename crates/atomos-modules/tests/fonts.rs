// SPDX-License-Identifier: Apache-2.0

//! The faces every script of the translations and the web needs, and colour
//! emoji, wherever a screen shows a person's text (the owner, 2026-12-26
//! 17:02; the fonts library, whose step the desktop and the kiosk plan):
//! what is laid and what the step downloads, run
//! against an in-memory image with a stand-in for the sandbox, which hands
//! each download its name's bytes. That the engine holds each download to
//! the release its module pins is the engine's (`tests/download.rs`); that
//! every catalogue is drawn with no glyph missing is the desktop's QEMU
//! test's, on the image's own fontconfig.

mod common;

use std::fmt::Write as _;

use atomos_engine::plan::{self, Auxiliary};
use atomos_font_index::order::{INTERFACE, MONOSPACE, SERIF};
use atomos_modulekit::download::{Downloads, Entry, Laid};
use atomos_modulekit::facility::Facility;
use atomos_modulekit::packages::Packages;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
use atomos_modules::fonts::{
    COPYRIGHT, DOCUMENT_FACES, EMOJI, FACES, LICENCE, LICENCE_TEXT, ORDER, Shown, copyright, order,
};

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

/// The steps that lay the faces for the machine (`fonts::lays`), each with
/// its module, the field it says asked for it and its downloads.
fn faces_steps(source: &str) -> Vec<(String, String, Vec<String>)> {
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&common::on("", source), &registry, &Auxiliary::new()).expect("a plan");
    plan.steps
        .into_iter()
        .filter(|planned| atomos_modules::fonts::lays(&planned.step))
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
            (planned.module.to_string(), declared, downloads)
        })
        .collect()
}

/// The downloads the steps laying the faces for the machine plan, each as
/// the plan holds it -- its name, its address, the most bytes it takes,
/// its SHA-256 and, for one object of a Git repository, the tag, the
/// commit, the path and the object -- a line each, after a line naming
/// `source`'s machine as `what`.
fn planned_downloads(what: &str, source: &str) -> String {
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&common::on("", source), &registry, &Auxiliary::new()).expect("a plan");
    let mut text = format!("== {what}\n");
    for planned in plan
        .steps
        .iter()
        .filter(|planned| atomos_modules::fonts::lays(&planned.step))
    {
        for download in &planned.step.downloads {
            let wanted = &download.wanted;
            let git = wanted.git.map_or_else(
                || "-".to_owned(),
                |object| {
                    format!(
                        "tag {} commit {} path {} object {}",
                        object.tag, object.commit, object.path, object.object
                    )
                },
            );
            let _ = writeln!(
                text,
                "{}\t{}\t{}\t{}\t{git}",
                wanted.name,
                wanted.template,
                wanted.most,
                wanted.sha256.unwrap_or("-")
            );
        }
    }
    text
}

/// Every download the step laying the faces `shown` takes asks for: every
/// face's archive, which holds the licence's text too.
fn every_download(shown: Shown) -> Vec<String> {
    shown
        .faces()
        .map(|face| face.download.name.to_owned())
        .collect()
}

/// Verifies: R9.7. Technique: scenario. Oracle: specification.
///
/// A desktop session's image carries every face, the documents' too, its
/// licence and its order (the owner, 2026-12-26 17:02: the faces are part
/// of the desktop's image; the coordinator's ruling of 2026-12-27: the
/// library is the one source of Noto, the PDF engine's too).
#[test]
fn a_desktop_lays_every_face_its_licence_and_its_order() {
    assert_eq!(
        faces_steps(DESKTOP),
        [(
            "desktop".to_owned(),
            "desktop".to_owned(),
            every_download(Shown::ScreenAndDocuments)
        )]
    );
    let image = common::build(DESKTOP, &Recording::default());
    for laid in Shown::ScreenAndDocuments.faces() {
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
        Some(copyright(Shown::ScreenAndDocuments).into_bytes())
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
/// too), and no document the PDF engine draws: none of the documents'
/// faces.
#[test]
fn a_kiosk_on_a_screen_lays_the_screen_s_faces_as_a_desktop_does() {
    assert_eq!(
        faces_steps(KIOSK),
        [(
            "kiosk".to_owned(),
            "kiosk".to_owned(),
            every_download(Shown::Screen)
        )]
    );
    let image = common::build(KIOSK, &Recording::default());
    for laid in FACES {
        assert_eq!(
            image.read(&laid.path()),
            Some(face(laid.download.name).as_slice())
        );
    }
    for left in DOCUMENT_FACES {
        assert_eq!(image.read(&left.path()), None, "{}", left.path());
    }
    assert_eq!(
        image.read(COPYRIGHT).map(<[u8]>::to_vec),
        Some(copyright(Shown::Screen).into_bytes())
    );
}

/// Verifies: R9.7. Technique: partition. Oracle: specification.
///
/// Where nothing is shown on a screen -- a machine with no session, a kiosk
/// drawing on the console -- no step lays the faces: no image without a
/// screen carries them.
#[test]
fn a_machine_without_a_screen_lays_no_face() {
    assert_eq!(faces_steps(""), []);
    assert_eq!(faces_steps(CONSOLE_KIOSK), []);
}

/// A sandbox as a test's build has, whose downloads refuse the licence's
/// text and hand every other file.
struct WithoutTheLicence;

impl Downloads for WithoutTheLicence {
    fn downloaded(&self, name: &str, laid: Laid) -> Result<Vec<u8>, Refusal> {
        common::sandboxes::Months.downloaded(name, laid)
    }

    fn entry(&self, name: &str, entry: &Entry, laid: Laid) -> Result<Vec<u8>, Refusal> {
        if *entry == LICENCE_TEXT {
            return Err(Refusal(format!("{} is not to be had", entry.name)));
        }
        common::sandboxes::Months.entry(name, entry, laid)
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

/// Verifies: R9.7. Technique: exhaustive. Oracle: specification (the
/// coordinator's ruling of 2026-12-27: Debian's `fonts-noto-core`, `-mono`
/// and `-cjk` leave the desktop's packages; the fonts library is the one
/// source of Noto; D-20261226-2153).
///
/// No package an image that lays the library's faces installs -- a
/// desktop's, its compositor's, a kiosk's browser's -- is one of Debian's
/// packages of Noto, which would lay a second face of a family the library
/// lays.
#[test]
fn no_image_that_lays_the_faces_installs_debian_s_noto() {
    let noto: Vec<&str> = atomos_modules::desktop::PACKAGES
        .iter()
        .chain(atomos_modules::desktop::COMPOSITOR_PACKAGES)
        .chain(&atomos_modules::browser::PACKAGES)
        .copied()
        .filter(|package| package.starts_with("fonts-noto"))
        .collect();
    assert_eq!(noto, Vec::<&str>::new());
}

/// Every package the plan of the machine `source` installs, in any step.
fn installs(source: &str) -> Vec<String> {
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&common::on("", source), &registry, &Auxiliary::new()).expect("a plan");
    plan.steps
        .into_iter()
        .flat_map(|planned| planned.step.installs)
        .collect()
}

/// Verifies: R9.7, REQ-BUILD-796. Technique: partition. Oracle: approved.
///
/// Wherever the faces are laid -- a desktop, a kiosk on its graphical
/// display -- the emoji are a face of the library, laid with the others
/// (D-20261226-1702: colour emoji in the desktop's image, in the vector
/// form the owner was shown; D-20261230-2239: one object of noto-emoji's
/// repository, fetched by Git's protocol): the plan's downloads, held to
/// the golden `desktop/faces-downloads`, take the face itself, one object
/// of noto-emoji's repository pinned by its tag, commit, path, name and
/// SHA-256; and no step installs Debian's bitmap build of it; where
/// nothing is shown on a screen, neither.
#[test]
fn the_emoji_are_the_library_s_vector_face_wherever_the_faces_are_laid() {
    // The plan's downloads of the desktop's and the kiosk's faces, the
    // emoji's Git object among them, held to the golden.
    common::golden_text(
        "desktop/faces-downloads",
        &format!(
            "{}{}",
            planned_downloads("a desktop session", DESKTOP),
            planned_downloads("a kiosk on its graphical display", KIOSK)
        ),
    );
    assert_eq!(EMOJI.entry, None, "the download is the face");
    for shown in [DESKTOP, KIOSK, "", CONSOLE_KIOSK] {
        assert!(
            !installs(shown)
                .iter()
                .any(|package| package == "fonts-noto-color-emoji"),
            "{shown}"
        );
    }
    for (_, _, downloads) in faces_steps(DESKTOP).into_iter().chain(faces_steps(KIOSK)) {
        assert!(
            downloads.iter().any(|name| name == EMOJI.download.name),
            "{downloads:?}"
        );
    }
    let image = common::build(KIOSK, &Recording::default());
    assert_eq!(
        image.read(&EMOJI.path()),
        Some(face(EMOJI.download.name).as_slice())
    );
}

/// Verifies: R9.7, REQ-PDF-42. Technique: exhaustive. Oracle: specification
/// (decision 0254 section 5: the faces the PDF engine's substitutes draw
/// are the desktop image's; the coordinator's ruling of 2026-12-27: those
/// of Noto the library's).
///
/// Every face a substitute of the PDF engine draws on the desktop image
/// (`atomos_pdf_font::substitute::DRAWN`) is laid there: each of Noto's a
/// family of a face the desktop's step lays, each other the interface's,
/// the serif, the monospace or the sans face of the desktop's own packages,
/// Cantarell and `DejaVu`.
#[test]
fn every_face_the_pdf_engine_s_substitutes_draw_is_laid_on_a_desktop() {
    let laid: Vec<&str> = Shown::ScreenAndDocuments
        .faces()
        .flat_map(|face| face.families.iter().copied())
        .collect();
    let packages = [INTERFACE, SERIF, MONOSPACE, "DejaVu Sans"];
    for drawn in atomos_pdf_font::substitute::DRAWN {
        let of_noto = drawn.family.starts_with("Noto ");
        assert!(
            if of_noto {
                laid.contains(&drawn.family)
            } else {
                packages.contains(&drawn.family)
            },
            "{drawn:?} is laid"
        );
    }
    let kiosk: Vec<&str> = Shown::Screen
        .faces()
        .flat_map(|face| face.families.iter().copied())
        .collect();
    assert!(!kiosk.contains(&"Noto Serif CJK JP"));
}
