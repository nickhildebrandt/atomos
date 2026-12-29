// SPDX-License-Identifier: Apache-2.0

//! The configuration of fontconfig the positions are laid out with, and
//! where what they were laid out in is recorded: the desktop image's own
//! packages', pinned as every oracle's are (`ci/oracles/packages`, decision
//! 0077) and laid out by `cargo xtask oracles lay`, never the faces of the
//! machine the tests run on, which neither has nor needs the image's.
//!
//! The configuration ([`configuration`]) names the laid-out
//! `/usr/share/fonts` alone and includes, in their order, the files of
//! fontconfig's configuration the packages lay into `/etc/fonts/conf.d`,
//! those `fontconfig-config`'s maintainer script links there
//! ([`LINKED_AT_INSTALL`]), and the one the image adds, `atomos-modules`'s own [`IMAGES_OWN`] -- but
//! [`LOCAL`]. The faces are what the packages carry, as fontconfig lists
//! them, and nothing keeps a list of them by hand.
//!
//! What the positions were laid out in is this crate's
//! `data/desktop-image-faces.txt` ([`recorded`]), which `tests/faces.rs`
//! writes from the packages and `atomos-cli`'s QEMU test
//! `desktop_session::a_desktop_machine_resolves_the_faces_its_text_goldens_were_laid_out_in`
//! holds a booted desktop machine's answers to. The display's own
//! configuration for reference pictures (R15.4, `display::FACES`) is
//! another file and stays as it is.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Where Debian's fontconfig keeps the configuration files it uses.
pub(crate) const CONFIGURATION_DIRECTORY: &str = "/etc/fonts/conf.d";

/// Where the faces are.
const FONTS: &str = "/usr/share/fonts";

/// The one file of the image's configuration left out: it includes the
/// machine's own `/etc/fonts/local.conf`, which the image does not have,
/// and a build machine's must never reach the layout.
const LOCAL: &str = "51-local.conf";

/// The file of fontconfig's configuration the image adds to the packages'
/// (`atomos_modules::desktop::FONT_ORDER`): `atomos-modules`'s data, from
/// this crate's directory.
const IMAGES_OWN: &str = "../atomos-modules/data/desktop/59-atomos-desktop.conf";

/// Where fontconfig's packages put the files of configuration that a link
/// in [`CONFIGURATION_DIRECTORY`] turns on.
const AVAILABLE: &str = "/usr/share/fontconfig/conf.avail";

/// The files of configuration `fontconfig-config`'s maintainer script
/// links into [`CONFIGURATION_DIRECTORY`] at its questions' defaults --
/// slight hinting, and no bitmap faces but emoji's -- rather than its
/// package shipping the link: an image runs the script, and the pinned
/// environment, unpacked without scripts, does not. Each from [`AVAILABLE`],
/// as the script links it; the QEMU test, which holds the image's
/// configuration to the record's, says where the two part.
const LINKED_AT_INSTALL: [&str; 2] = ["10-hinting-slight.conf", "70-no-bitmaps-except-emoji.conf"];

/// The record's own place: this crate's data.
const RECORDED: &str = "data/desktop-image-faces.txt";

/// The record of what the positions were laid out in.
pub(crate) fn recorded() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(RECORDED)
}

/// The path `image_path` -- a path as the image has it -- is laid out at
/// beneath `root`, a link at its end followed as the image would follow
/// it: within the image.
pub(crate) fn within(root: &Path, image_path: &str) -> PathBuf {
    let mut at = image_path.to_owned();
    for _ in 0..8 {
        let laid = root.join(at.trim_start_matches('/'));
        let Ok(target) = std::fs::read_link(&laid) else {
            return laid;
        };
        let target = target.to_string_lossy().into_owned();
        at = if target.starts_with('/') {
            target
        } else {
            let (directory, _) = at.rsplit_once('/').unwrap_or(("", ""));
            normalised(&format!("{directory}/{target}"))
        };
    }
    panic!("{image_path} beneath {}: links past eight", root.display())
}

/// `path`, absolute, without its `.` and `..`.
fn normalised(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            named => parts.push(named),
        }
    }
    format!("/{}", parts.join("/"))
}

/// The image's files of fontconfig's configuration, by name, in order,
/// each where it is read from: the packages' laid out beneath `root`, and
/// [`IMAGES_OWN`].
pub(crate) fn configuration_files(root: &Path) -> Vec<(String, PathBuf)> {
    let directory = root.join(CONFIGURATION_DIRECTORY.trim_start_matches('/'));
    let mut files: Vec<(String, PathBuf)> = std::fs::read_dir(&directory)
        .unwrap_or_else(|error| panic!("{}: {}", directory.display(), atomos_error::said(&error)))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| {
            Path::new(name)
                .extension()
                .is_some_and(|extension| extension == "conf")
        })
        .map(|name| {
            let path = within(root, &format!("{CONFIGURATION_DIRECTORY}/{name}"));
            (name, path)
        })
        .collect();
    for name in LINKED_AT_INSTALL {
        if !files.iter().any(|(laid, _)| laid == name) {
            files.push((
                name.to_owned(),
                within(root, &format!("{AVAILABLE}/{name}")),
            ));
        }
    }
    let own = Path::new(env!("CARGO_MANIFEST_DIR")).join(IMAGES_OWN);
    let name = own
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    files.push((name, own));
    files.sort();
    files
}

/// The configuration of fontconfig the positions are laid out with: the
/// faces the packages laid out beneath `root` and no other -- but those in
/// `left_out`, directories as the image has them, rejected -- each file of
/// the image's configuration included by its path in order but [`LOCAL`],
/// and the cache in `cache`. A file that is not there makes fontconfig drop
/// this configuration for its own fallback, which takes every face of the
/// machine: the families a label's context lists are held to the faces'
/// own, which catches it.
pub(crate) fn configuration(root: &Path, cache: &Path, left_out: &[&str]) -> String {
    let mut written = String::from(
        "<?xml version=\"1.0\"?>\n<!DOCTYPE fontconfig SYSTEM \"urn:fontconfig:fonts.dtd\">\n<fontconfig>\n",
    );
    let fonts = root.join(FONTS.trim_start_matches('/'));
    let _ = writeln!(written, "  <dir>{}</dir>", fonts.display());
    let _ = writeln!(written, "  <cachedir>{}</cachedir>", cache.display());
    if !left_out.is_empty() {
        written.push_str("  <selectfont><rejectfont>");
        for directory in left_out {
            let rejected = root.join(directory.trim_start_matches('/'));
            let _ = write!(written, "<glob>{}/*</glob>", rejected.display());
        }
        written.push_str("</rejectfont></selectfont>\n");
    }
    for (name, path) in configuration_files(root) {
        if name != LOCAL {
            let _ = writeln!(
                written,
                "  <include ignore_missing=\"no\">{}</include>",
                path.display()
            );
        }
    }
    written.push_str("</fontconfig>\n");
    written
}
